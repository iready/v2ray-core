package singtun

import (
	"context"
	"log"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	stun "github.com/sagernet/sing-tun"
	proxydns "github.com/v2fly/v2ray-core/v5/proxy/dns"
)

var (
	liveUDP atomic.Int32
	LiveTCP atomic.Int32
	UploadBytes, DownloadBytes atomic.Uint64

	activeTunMu   sync.Mutex
	activeTunIf   stun.Tun
	activeTunOpts stun.Options
)

const (
	icmpTimeout = 5 * time.Second
	// 长连接（微信、QUIC）要扛过静默心跳。DNS/NTP 在 handleUDP 里单独收到 5 秒，避免再把 NAT 槽打满。
	udpTimeout = 3 * time.Minute
	udpOneShot = 5 * time.Second
)

// LiveUDP 当前还没收掉的 TUN UDP 会话数。
func LiveUDP() int { return int(liveUDP.Load()) }

type Engine struct {
	tunIf    stun.Tun
	tunStack stun.Stack
	cancel   context.CancelFunc
	handler  *Handler
}

func StartWithOptions(ctx context.Context, opts stun.Options, stackName string, handler *Handler) (*Engine, error) {
	engineCtx, engineCancel := context.WithCancel(ctx)
	if opts.FileDescriptor <= 0 && HasFileDescriptorProvider() {
		fd, err := acquireProvidedFileDescriptor()
		if err != nil {
			engineCancel()
			return nil, err
		}
		opts.FileDescriptor = fd
		opts.EXP_ExternalConfiguration = true
		opts.AutoRoute = false
		opts.StrictRoute = false
		stackName = "gvisor"
	}
	if err := attachInterfaceMonitors(&opts); err != nil {
		engineCancel()
		return nil, err
	}
	if opts.InterfaceFinder == nil && needsInterfaceMonitor(opts) {
		if err := EnsureStandaloneMonitor(); err != nil {
			engineCancel()
			detachInterfaceMonitors()
			return nil, err
		}
		opts.InterfaceFinder = CurrentInterfaceFinder()
	}
	if handler != nil && (stackName == "gvisor" || opts.FileDescriptor > 0) {
		handler.SetUserspaceOnly(true)
	}
	at := time.Now()
	tunIf, err := stun.New(opts)
	// Only retry the known Windows adapter teardown race, never permissions/config errors.
	for attempt := 1; err != nil && attempt < 4 && strings.Contains(err.Error(), "create adapter") && strings.Contains(err.Error(), "open existing adapter"); attempt++ {
		log.Printf("phase=tun_adapter retry=%d err=%v", attempt, err)
		select {
		case <-ctx.Done():
			engineCancel()
			detachInterfaceMonitors()
			return nil, ctx.Err()
		case <-time.After(time.Duration(attempt) * 250 * time.Millisecond):
		}
		tunIf, err = stun.New(opts)
	}
	log.Printf("phase=tun_adapter elapsed=%s err=%v", time.Since(at), err)
	if err != nil {
		engineCancel()
		detachInterfaceMonitors()
		return nil, err
	}

	stackOpts := stun.StackOptions{
		Context:                engineCtx,
		Tun:                    tunIf,
		TunOptions:             opts,
		UDPTimeout:             udpTimeout,
		ICMPTimeout:            icmpTimeout,
		Handler:                handler,
		Logger:                 nopLogger{},
		InterfaceFinder:        opts.InterfaceFinder,
		ForwarderBindInterface: opts.InterfaceFinder != nil,
	}
	var tunStack stun.Stack
	if opts.FileDescriptor > 0 && stackName == "gvisor" {
		tunStack, err = newExternalGVisorStack(stackOpts)
	} else {
		tunStack, err = stun.NewStack(stackName, stackOpts)
	}
	if err != nil {
		engineCancel()
		_ = tunIf.Close()
		detachInterfaceMonitors()
		return nil, err
	}

	if err := tunStack.Start(); err != nil {
		engineCancel()
		_ = tunStack.Close()
		_ = tunIf.Close()
		detachInterfaceMonitors()
		return nil, err
	}
	if err := tunIf.Start(); err != nil {
		engineCancel()
		_ = tunStack.Close()
		_ = tunIf.Close()
		detachInterfaceMonitors()
		return nil, err
	}

	active := make([]netip.Prefix, 0, len(opts.Inet4Address)+len(opts.Inet6Address))
	active = append(active, opts.Inet4Address...)
	active = append(active, opts.Inet6Address...)
	proxydns.SetActiveTunPrefixes(active)

	activeTunMu.Lock()
	activeTunIf = tunIf
	activeTunOpts = opts
	activeTunMu.Unlock()

	return &Engine{tunIf: tunIf, tunStack: tunStack, cancel: engineCancel, handler: handler}, nil
}

func SuspendAutoRoutes() error {
	activeTunMu.Lock()
	tunIf := activeTunIf
	opts := activeTunOpts
	activeTunMu.Unlock()
	if tunIf == nil || !opts.AutoRoute || opts.EXP_ExternalConfiguration {
		return nil
	}
	all4 := []netip.Prefix{netip.PrefixFrom(netip.IPv4Unspecified(), 0)}
	all6 := []netip.Prefix{netip.PrefixFrom(netip.IPv6Unspecified(), 0)}
	empty := opts
	if len(opts.Inet4Address) > 0 {
		empty.Inet4RouteAddress = all4
		empty.Inet4RouteExcludeAddress = all4
	}
	if len(opts.Inet6Address) > 0 {
		empty.Inet6RouteAddress = all6
		empty.Inet6RouteExcludeAddress = all6
	}
	return tunIf.UpdateRouteOptions(empty)
}

func ResumeAutoRoutes() error {
	activeTunMu.Lock()
	tunIf := activeTunIf
	opts := activeTunOpts
	activeTunMu.Unlock()
	if tunIf == nil || !opts.AutoRoute || opts.EXP_ExternalConfiguration {
		return nil
	}
	return tunIf.UpdateRouteOptions(opts)
}

func (e *Engine) Close() error {
	if e == nil {
		return nil
	}
	activeTunMu.Lock()
	if activeTunIf == e.tunIf {
		activeTunIf = nil
		activeTunOpts = stun.Options{}
	}
	activeTunMu.Unlock()
	proxydns.SetActiveTunPrefixes(nil)
	defer detachInterfaceMonitors()
	if e.handler != nil {
		e.handler.BeginClose()
	}
	if e.cancel != nil {
		e.cancel()
	}
	var first error
	if e.tunStack != nil {
		if err := e.tunStack.Close(); err != nil && first == nil {
			first = err
		}
	}
	if e.handler != nil {
		e.handler.WaitConnections(1500 * time.Millisecond)
	}
	if e.tunIf != nil {
		if err := e.tunIf.Close(); err != nil && first == nil {
			first = err
		}
	}
	return first
}
