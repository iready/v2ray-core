package singtun

import (
	"context"
	"log"
	"net/netip"
	"strings"
	"sync/atomic"
	"time"

	stun "github.com/sagernet/sing-tun"
	proxydns "github.com/v2fly/v2ray-core/v5/proxy/dns"
)

var liveUDP atomic.Int32
var LiveTCP atomic.Int32
var UploadBytes, DownloadBytes atomic.Uint64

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

	return &Engine{tunIf: tunIf, tunStack: tunStack, cancel: engineCancel, handler: handler}, nil
}

func (e *Engine) Close() error {
	if e == nil {
		return nil
	}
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
