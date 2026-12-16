package tunctl

import (
	"context"
	"net"
	"strings"
	"time"
)

// DialPhysicalTCP 绑物理网卡打 TCP，直连物理 DNS 解析，不经 TUN / 系统 127.0.0.1 DNS。
func DialPhysicalTCP(ctx context.Context, address string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		return nil, err
	}
	if net.ParseIP(host) == nil {
		ip, err := resolveCNHost(ctx, host)
		if err != nil {
			return nil, err
		}
		if ip == "" {
			return nil, &net.DNSError{Err: "no A record", Name: host, IsNotFound: true}
		}
		host = ip
	}
	timeout := 2 * time.Second
	if deadline, ok := ctx.Deadline(); ok {
		if remain := time.Until(deadline); remain > 0 && remain < timeout {
			timeout = remain
		}
	}
	d := net.Dialer{Timeout: timeout, Control: bindPhysicalControl}
	return d.DialContext(ctx, "tcp", net.JoinHostPort(host, port))
}

func lookupFamilyForNetwork(network string) string {
	switch {
	case strings.HasSuffix(network, "4"):
		return "ip4"
	case strings.HasSuffix(network, "6"):
		return "ip6"
	default:
		return "ip"
	}
}

// DialPhysicalContext 供控制面长连接（wire WebSocket）等在 TUN 活跃时绕过虚拟网卡直连物理口。
// 未启用 dial-bind 时退化为普通系统直连；启用时通过 IP_UNICAST_IF / IP_BOUND_IF / SO_BINDTODEVICE 绑定物理网卡。
func DialPhysicalContext(ctx context.Context, network, address string) (net.Conn, error) {
	if getDialBindIface() != "" {
		if host, port, err := net.SplitHostPort(address); err == nil && net.ParseIP(host) == nil && !isLoopbackAddr(address) {
			if ip, rerr := resolvePhysicalHost(ctx, lookupFamilyForNetwork(network), host); rerr == nil && ip != "" {
				address = net.JoinHostPort(ip, port)
			}
		}
	}
	d := net.Dialer{
		Timeout:   15 * time.Second,
		KeepAlive: 30 * time.Second,
		Control:   bindPhysicalControl,
	}
	return d.DialContext(ctx, network, address)
}
