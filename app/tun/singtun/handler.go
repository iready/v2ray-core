package singtun

import (
	"context"
	"errors"
	"io"
	stdlog "log"
	"net"
	"net/netip"
	"os"
	"runtime/debug"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/v2fly/v2ray-core/v5/app/proxyman"
	"github.com/v2fly/v2ray-core/v5/common"
	"github.com/v2fly/v2ray-core/v5/common/buf"
	"github.com/v2fly/v2ray-core/v5/common/log"
	v2net "github.com/v2fly/v2ray-core/v5/common/net"
	udp_proto "github.com/v2fly/v2ray-core/v5/common/protocol/udp"
	"github.com/v2fly/v2ray-core/v5/common/serial"
	"github.com/v2fly/v2ray-core/v5/common/session"
	"github.com/v2fly/v2ray-core/v5/common/signal"
	"github.com/v2fly/v2ray-core/v5/common/task"
	"github.com/v2fly/v2ray-core/v5/features/outbound"
	"github.com/v2fly/v2ray-core/v5/features/policy"
	"github.com/v2fly/v2ray-core/v5/features/routing"
	"github.com/v2fly/v2ray-core/v5/main/z/applog"
	"github.com/v2fly/v2ray-core/v5/transport/internet/udp"

	stun "github.com/sagernet/sing-tun"
	"github.com/sagernet/sing-tun/ping"
	singbuf "github.com/sagernet/sing/common/buf"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

const maxLiveTUNConns = 4096

var (
	ifaceOffline        atomic.Bool
	errInterfaceOffline = errors.New("default network interface offline")
)

func SetInterfaceOffline(offline bool) { ifaceOffline.Store(offline) }

func InterfaceOffline() bool { return ifaceOffline.Load() }

type Handler struct {
	ctx           context.Context
	dispatcher    routing.Dispatcher
	router        routing.Router
	outbound      outbound.Manager
	policyManager policy.Manager
	tag           string
	userLevel     uint32
	sniffing      *proxyman.SniffingConfig
	excludeSet    *prefixSet
	hostIndex     *hostBypassIndex
	tunAddrSet    map[netip.Addr]struct{}
	userspaceOnly bool

	closeMu    sync.RWMutex
	closing    bool
	liveConns  atomic.Int32
	connWG     sync.WaitGroup
	connCtx    context.Context
	connCancel context.CancelFunc
}

func (h *Handler) SetUserspaceOnly(v bool) { h.userspaceOnly = v }

func NewHandler(ctx context.Context, dispatcher routing.Dispatcher, router routing.Router, outboundManager outbound.Manager, policyManager policy.Manager, input ConfigInput, exclude []netip.Prefix, bypassHosts []string, tunAddrs []netip.Addr) *Handler {
	tunSet := make(map[netip.Addr]struct{}, len(tunAddrs))
	for _, a := range tunAddrs {
		tunSet[a] = struct{}{}
	}
	connCtx, connCancel := context.WithCancel(ctx)
	return &Handler{
		ctx:           ctx,
		dispatcher:    dispatcher,
		router:        router,
		outbound:      outboundManager,
		policyManager: policyManager,
		tag:           input.Tag,
		userLevel:     input.UserLevel,
		sniffing:      input.SniffingSettings,
		excludeSet:    newPrefixSet(exclude),
		hostIndex:     buildHostBypassIndex(bypassHosts),
		tunAddrSet:    tunSet,
		connCtx:       connCtx,
		connCancel:    connCancel,
	}
}

func (h *Handler) BeginClose() {
	if h == nil {
		return
	}
	h.closeMu.Lock()
	h.closing = true
	cancel := h.connCancel
	h.closeMu.Unlock()
	if cancel != nil {
		cancel()
	}
}

func (h *Handler) WaitConnections(timeout time.Duration) {
	if h == nil {
		return
	}
	done := make(chan struct{})
	go func() {
		h.connWG.Wait()
		close(done)
	}()
	if timeout <= 0 {
		<-done
		return
	}
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case <-done:
	case <-timer.C:
	}
}

func (h *Handler) tryTrackConn() bool {
	h.closeMu.RLock()
	defer h.closeMu.RUnlock()
	if h.closing {
		return false
	}
	if InterfaceOffline() {
		applog.LimitedPrintf("tun_iface_offline", "tun 新连接已拒绝: 默认网卡离线")
		return false
	}
	if n := h.liveConns.Add(1); n > maxLiveTUNConns {
		h.liveConns.Add(-1)
		applog.LimitedPrintf("tun_conn_limit", "tun 新连接已拒绝: 并发达到上限 %d", maxLiveTUNConns)
		return false
	}
	h.connWG.Add(1)
	return true
}

func (h *Handler) releaseConn() {
	h.liveConns.Add(-1)
	h.connWG.Done()
}

var errRejectQUIC = errors.New("quic rejected by routing policy")

func (h *Handler) PrepareConnection(network string, source M.Socksaddr, destination M.Socksaddr, routeContext stun.DirectRouteContext, timeout time.Duration) (stun.DirectRouteDestination, error) {
	destAddr := destination.Addr
	// 网页刷新会打大量 QUIC(UDP/443) 与局域网发现包；进 NAT/出站后再 blackhole 仍会占满 CPU/套接字。
	if network == N.NetworkUDP && shouldDropUDP(destination) {
		return nil, stun.ErrDrop
	}
	// 被策略拒绝的 QUIC (UDP/443) 立即返回非 ErrDrop 错误，使 gVisor/sing-tun 立即回 ICMP Port Unreachable 逼迫浏览器毫秒级回退 TCP/TLS。
	if network == N.NetworkUDP && destination.Port == 443 && h.shouldRejectQUIC(source, destination) {
		return nil, errRejectQUIC
	}
	// FakeDNS 池必须进 userspace（嗅探改写域名）；gvisor 对 ErrBypass 会 RST → connection refused。
	if IsFakeDNSAddr(destAddr) {
		return nil, nil
	}
	if h.userspaceOnly {
		return nil, nil
	}
	if (destAddr.IsValid() && h.shouldBypass(destAddr)) || h.shouldBypassPreMatch(network, source, destination) {
		if network == N.NetworkICMP {
			return ping.ConnectDestination(context.Background(), nopLogger{}, nil, destAddr, routeContext, timeout)
		}
		return nil, stun.ErrBypass
	}
	if InterfaceOffline() {
		if network == N.NetworkUDP || network == N.NetworkICMP {
			return nil, stun.ErrDrop
		}
		return nil, errInterfaceOffline
	}
	return nil, nil
}

func shouldDropUDP(destination M.Socksaddr) bool {
	addr := destination.Addr
	if addr.IsValid() && (addr.IsMulticast() || addr.IsLinkLocalMulticast() || addr.IsLinkLocalUnicast() || addr.IsUnspecified()) {
		return true
	}
	return false
}

func udpIdle(destination M.Socksaddr) time.Duration {
	if destination.Port == 53 || destination.Port == 123 {
		return udpOneShot
	}
	return udpTimeout
}

func (h *Handler) shouldBypass(addr netip.Addr) bool {
	if !addr.IsValid() {
		return false
	}
	if h.isTunInterfaceAddr(addr) {
		return false
	}
	if bypass, ok := globalBypassCache.lookup(addr); ok {
		return bypass
	}
	bypass := h.excludeSet.Contains(addr) || h.hostIndex.contains(addr)
	globalBypassCache.store(addr, bypass)
	return bypass
}

func (h *Handler) isTunInterfaceAddr(addr netip.Addr) bool {
	_, ok := h.tunAddrSet[addr]
	return ok
}

func (h *Handler) NewConnectionEx(ctx context.Context, conn net.Conn, source M.Socksaddr, destination M.Socksaddr, onClose N.CloseHandlerFunc) {
	if !h.tryTrackConn() {
		_ = conn.Close()
		if onClose != nil {
			onClose(nil)
		}
		return
	}
	go func() {
		defer h.releaseConn()
		defer func() {
			if onClose != nil {
				onClose(nil)
			}
		}()
		defer recoverConn("tcp", destination, conn)
		// gvisor 握手是懒的：出站拨号结束前不会 SYN-ACK。代理一慢，对端 connect 就停在 SYN，直到调用方超时。
		handshakeAt := time.Now()
		if err := acceptTUNHandshake(conn); err != nil {
			applog.LimitedPrintf("tun_handshake_error:"+destination.String(), "tun tcp %s 握手失败 %s: %v", destination, time.Since(handshakeAt).Round(time.Millisecond), err)
			_ = conn.Close()
			return
		}
		if d := time.Since(handshakeAt); d >= 200*time.Millisecond {
			applog.LimitedPrintf("tun_handshake_slow:"+destination.String(), "tun tcp %s 握手 %s", destination, d.Round(time.Millisecond))
		}
		_ = h.handleTCP(ctx, conn, source, destination)
	}()
}

func acceptTUNHandshake(conn net.Conn) error {
	hs, ok := conn.(interface{ HandshakeSuccess() error })
	if !ok {
		return nil
	}
	return hs.HandshakeSuccess()
}

func (h *Handler) handleTCP(ctx context.Context, conn net.Conn, source M.Socksaddr, destination M.Socksaddr) error {
	LiveTCP.Add(1)
	defer LiveTCP.Add(-1)
	defer conn.Close()

	inboundCtx := session.ContextWithInbound(ctx, &session.Inbound{Tag: h.tag})
	sessionPolicy := h.policyManager.ForLevel(h.userLevel)

	dest := socksaddrToTCPDestination(destination)
	src := socksaddrToTCPDestination(source)
	inboundCtx = log.ContextWithAccessMessage(inboundCtx, &log.AccessMessage{
		From:   src,
		To:     dest,
		Status: log.AccessAccepted,
	})
	inboundCtx = h.withSniffing(inboundCtx)
	inboundCtx = h.withDNSHijack(inboundCtx, dest)

	started := time.Now()
	up := newRateMeter(started)
	down := newRateMeter(started)
	defer logTCPFlow(inboundCtx, dest, started, up, down)

	inboundCtx, cancel := context.WithCancel(inboundCtx)
	defer cancel()
	if h.connCtx != nil {
		stopCancel := context.AfterFunc(h.connCtx, cancel)
		defer stopCancel()
	}
	timer := signal.CancelAfterInactivity(inboundCtx, cancel, sessionPolicy.Timeouts.ConnectionIdle)

	dialAt := time.Now()
	link, err := h.dispatcher.Dispatch(inboundCtx, dest)
	if d := time.Since(dialAt); err != nil || d >= time.Second {
		applog.LimitedPrintf("tun_dispatch:"+dest.String(), "tun tcp %s 出站 %s: %v", dest, d.Round(time.Millisecond), err)
	}
	if err != nil {
		return err
	}

	responseDone := func() error {
		defer timer.SetTimeout(sessionPolicy.Timeouts.UplinkOnly)
		if err := buf.Copy(link.Reader, buf.NewWriter(conn), buf.UpdateActivity(timer), buf.CountFunc(func(n int) { down.addSec(n, coarseNowSec()) }), buf.CountAtomic(&DownloadBytes)); err != nil {
			return err
		}
		return nil
	}
	requestDone := func() error {
		defer timer.SetTimeout(sessionPolicy.Timeouts.DownlinkOnly)
		if err := buf.Copy(buf.NewReader(conn), link.Writer, buf.UpdateActivity(timer), buf.CountFunc(func(n int) { up.addSec(n, coarseNowSec()) }), buf.CountAtomic(&UploadBytes)); err != nil {
			return err
		}
		return nil
	}
	requestDoneAndCloseWriter := task.OnSuccess(requestDone, task.Close(link.Writer))
	if err := task.Run(inboundCtx, requestDoneAndCloseWriter, responseDone); err != nil {
		common.Interrupt(link.Reader)
		common.Interrupt(link.Writer)
		return err
	}
	return nil
}

var (
	coarseClockOnce sync.Once
	coarseUnixSec   atomic.Int64
)

func initCoarseClock() {
	coarseClockOnce.Do(func() {
		coarseUnixSec.Store(time.Now().Unix())
		go func() {
			ticker := time.NewTicker(time.Second)
			defer ticker.Stop()
			for t := range ticker.C {
				coarseUnixSec.Store(t.Unix())
			}
		}()
	})
}

func coarseNowSec() int64 {
	initCoarseClock()
	return coarseUnixSec.Load()
}

type rateMeter struct {
	startSec  int64
	total     uint64
	bucketSec int64
	bucketN   uint64
	peak      uint64
}

func newRateMeter(start time.Time) *rateMeter {
	return &rateMeter{startSec: start.Unix(), bucketSec: -1}
}

func (m *rateMeter) add(n int, now time.Time) {
	m.addSec(n, now.Unix())
}

func (m *rateMeter) addSec(n int, nowSec int64) {
	if n <= 0 {
		return
	}
	m.total += uint64(n)
	sec := nowSec - m.startSec
	if sec < 0 {
		sec = 0
	}
	if sec == m.bucketSec {
		m.bucketN += uint64(n)
		return
	}
	if m.bucketN > m.peak {
		m.peak = m.bucketN
	}
	m.bucketSec = sec
	m.bucketN = uint64(n)
}

func (m *rateMeter) finish(elapsed time.Duration) (total uint64, peakPerSec uint64) {
	peak := m.peak
	if m.bucketN > peak {
		peak = m.bucketN
	}
	if m.total > 0 && elapsed < time.Second {
		secs := elapsed.Seconds()
		if secs < 0.1 {
			secs = 0.1
		}
		burst := uint64(float64(m.total) / secs)
		if burst > peak {
			peak = burst
		}
	}
	return m.total, peak
}

func flowTarget(ctx context.Context, dest v2net.Destination) string {
	if msg := log.AccessMessageFromContext(ctx); msg != nil && msg.To != nil {
		if s := strings.TrimSpace(serial.ToString(msg.To)); s != "" {
			return s
		}
	}
	return dest.String()
}

func logTCPFlow(ctx context.Context, dest v2net.Destination, started time.Time, up, down *rateMeter) {
	elapsed := time.Since(started)
	upN, upPeak := up.finish(elapsed)
	downN, downPeak := down.finish(elapsed)
	if upN < 64*1024 && elapsed < time.Second {
		return
	}
	via := ""
	if msg := log.AccessMessageFromContext(ctx); msg != nil {
		via = msg.Detour
	}
	target := flowTarget(ctx, dest)
	applog.LimitedPrintf("tun_tcp_flow:"+via+":"+target,
		"tun tcp %s via=%s up=%d down=%d 用时 %s up_peak=%.0f KB/s down_peak=%.0f KB/s",
		target, via, upN, downN, elapsed.Round(time.Millisecond),
		float64(upPeak)/1024, float64(downPeak)/1024)
}

func (h *Handler) NewPacketConnectionEx(ctx context.Context, conn N.PacketConn, source M.Socksaddr, destination M.Socksaddr, onClose N.CloseHandlerFunc) {
	if !h.tryTrackConn() {
		_ = conn.Close()
		if onClose != nil {
			onClose(nil)
		}
		return
	}
	go func() {
		defer h.releaseConn()
		defer func() {
			if onClose != nil {
				onClose(nil)
			}
		}()
		defer recoverConn("udp", destination, conn)
		_ = h.handleUDP(ctx, conn, source, destination)
	}()
}

// recoverConn 单条连接 panic 只关这条；进程退出会留下指向本机的系统 DNS，整机断网。
func recoverConn(network string, destination M.Socksaddr, conn io.Closer) {
	if r := recover(); r != nil {
		stdlog.Printf("panic tun %s %s: %v\n%s", network, destination, r, debug.Stack())
		_ = conn.Close()
	}
}

func (h *Handler) handleUDP(ctx context.Context, conn N.PacketConn, source M.Socksaddr, destination M.Socksaddr) error {
	liveUDP.Add(1)
	defer liveUDP.Add(-1)
	defer conn.Close()
	idle := udpIdle(destination)
	if idle == udpOneShot {
		if s, ok := conn.(interface{ SetTimeout(time.Duration) bool }); ok {
			s.SetTimeout(idle)
		}
	}
	// 取消上下文并关闭 SplitDispatcher，否则出站 ListenPacket 套接字会永久泄漏。
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	if h.connCtx != nil {
		stopCancel := context.AfterFunc(h.connCtx, cancel)
		defer stopCancel()
	}

	inboundCtx := session.ContextWithInbound(ctx, &session.Inbound{Tag: h.tag})
	inboundCtx = h.withSniffing(inboundCtx)

	// DNS/NTP 短回收；其余 UDP 跟 udpTimeout，避免长连接静默几秒就被拆掉重连。
	udpServer := udp.NewSplitDispatcherWithIdle(h.dispatcher, func(ctx context.Context, packet *udp_proto.Packet) {
		defer packet.Payload.Release()
		buffer := singbuf.NewPacket()
		defer buffer.Release()
		_, _ = buffer.Write(packet.Payload.Bytes())
		// gVisor UDPBackWriter.WritePacket 的第二个参数是回包源地址（即原远端 destination/packet.Source），传 client source 会被内核丢弃。
		replyFrom := destinationToSocksaddr(packet.Source)
		if !replyFrom.IsIP() {
			replyFrom = destination
		}
		if err := conn.WritePacket(buffer, replyFrom); err == nil {
			DownloadBytes.Add(uint64(packet.Payload.Len()))
		}
	}, idle)
	defer common.Close(udpServer)

	buffer := singbuf.NewPacket()
	defer buffer.Release()
	_ = conn.SetReadDeadline(time.Now().Add(idle))
	lastDeadlineSec := coarseNowSec()
	seenPacket := false
	for {
		buffer.Reset()
		remote, err := conn.ReadPacket(buffer)
		if err != nil {
			if errors.Is(err, net.ErrClosed) || errors.Is(err, context.Canceled) || errors.Is(err, os.ErrDeadlineExceeded) {
				return nil
			}
			select {
			case <-ctx.Done():
				return nil
			default:
			}
			return err
		}
		if nowSec := coarseNowSec(); nowSec != lastDeadlineSec {
			lastDeadlineSec = nowSec
			_ = conn.SetReadDeadline(time.Now().Add(idle))
		}
		if !seenPacket {
			seenPacket = true
			h.noteQUICDrop(source, remote)
		}
		UploadBytes.Add(uint64(buffer.Len()))
		payload := buf.NewWithSize(int32(buffer.Len()))
		_, _ = payload.Write(buffer.Bytes())
		dest := socksaddrToUDPDestination(remote)
		// TUN UDP 量极大，跳过 per-packet access 日志（仍走 routing / DNS hijack）。
		pktCtx := h.withDNSHijack(inboundCtx, dest)
		udpServer.Dispatch(pktCtx, dest, payload)
	}
}

func (h *Handler) shouldRejectQUIC(source, destination M.Socksaddr) bool {
	if h.router == nil || destination.Port != 443 {
		return false
	}
	tag, _ := h.resolveOutboundTag(N.NetworkUDP, source, destination)
	if tag != "blackhole" && tag != "block" {
		return false
	}
	applog.LimitedPrintf("tun_quic_drop:"+destination.String(), "tun udp %s QUIC 已拒绝(ICMP)", destination)
	return true
}

func (h *Handler) noteQUICDrop(source, remote M.Socksaddr) {
	if h.router == nil || remote.Port != 443 {
		return
	}
	tag, _ := h.resolveOutboundTag(N.NetworkUDP, source, remote)
	if tag != "blackhole" && tag != "block" {
		return
	}
	applog.LimitedPrintf("tun_quic_drop:"+remote.String(), "tun udp %s QUIC 已丢弃", remote)
}

func (h *Handler) withSniffing(ctx context.Context) context.Context {
	content := new(session.Content)
	if h.sniffing != nil {
		content.SniffingRequest.Enabled = h.sniffing.Enabled
		content.SniffingRequest.OverrideDestinationForProtocol = h.sniffing.DestinationOverride
		content.SniffingRequest.MetadataOnly = h.sniffing.MetadataOnly
	}
	return session.ContextWithContent(ctx, content)
}

func (h *Handler) withDNSHijack(ctx context.Context, dest v2net.Destination) context.Context {
	if dest.Port != 53 {
		return ctx
	}
	if dest.Network != v2net.Network_UDP && dest.Network != v2net.Network_TCP {
		return ctx
	}
	// 命中绕行计划的地址（用户配置的国内/内网 DNS 等）不强劫进 dns-out，避免回环死锁。
	if !h.userspaceOnly && dest.Address.Family().IsIP() {
		if addr, ok := netip.AddrFromSlice(dest.Address.IP()); ok && h.shouldBypass(addr.Unmap()) {
			return ctx
		}
	}
	return session.SetForcedOutboundTagToContext(ctx, TunDNSOutboundTag)
}

func socksaddrToTCPDestination(addr M.Socksaddr) v2net.Destination {
	return v2net.TCPDestination(v2net.IPAddress(addr.Addr.AsSlice()), v2net.Port(addr.Port))
}

func socksaddrToUDPDestination(addr M.Socksaddr) v2net.Destination {
	return v2net.UDPDestination(v2net.IPAddress(addr.Addr.AsSlice()), v2net.Port(addr.Port))
}

func destinationToSocksaddr(dest v2net.Destination) M.Socksaddr {
	if !dest.Address.Family().IsIP() {
		return M.Socksaddr{}
	}
	addr, ok := netip.AddrFromSlice(dest.Address.IP())
	if !ok {
		return M.Socksaddr{}
	}
	return M.SocksaddrFrom(addr.Unmap(), uint16(dest.Port))
}
