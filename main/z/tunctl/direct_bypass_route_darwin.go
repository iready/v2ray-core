//go:build darwin

package tunctl

import (
	"net"
	"net/netip"
	"strings"
)

func ensureDirectBypassRoute(network, address string) {
	if strings.TrimSpace(network) == "" {
		return
	}
	host := dialHost(address)
	if host == "" {
		return
	}
	ip := net.ParseIP(host)
	if ip == nil {
		// 禁止在 dial 路径做系统 DNS：TUN 下系统 DNS=127.0.0.1→dokodemo→dns-out，
		// 出站 dial 再 LookupIP 会自引用死锁，DNS 全挂。
		return
	}
	ensureDirectBypassForIP(ip)
}

func ensureDirectBypassForIP(ip net.IP) {
	addr, ok := netipAddrFromIP(ip)
	if !ok {
		return
	}
	prepareDirectOutboundBypass(addr)
}

// prepareDirectOutboundBypass 出站拨号前为真实公网 IP 写系统绕行。
// 不再只限 geoip:cn：海外直连（如 dola）同样需要绕开 TUN 的 /2 路由，
// 否则 freedom 重拨仍被吸回 utun，表现为 up>0 down=0 约 1s 断开。
// 拨号控制回调拿不到出站 tag，所以代理节点自己的服务器 IP 也会被加上主机绕行；这正是避免代理回环需要的。
// FakeDNS 池、私网、CGNAT 不加。
func prepareDirectOutboundBypass(addr netip.Addr) {
	if !shouldOSBypassDirectAddr(addr) {
		return
	}
	defaultManager.ensureBypassHost(addr.String())
}

// prepareChinaOutboundBypass 保留旧名给 SetOutboundBypassPrepare；语义已扩为全部直连公网 IP。
func prepareChinaOutboundBypass(addr netip.Addr) {
	prepareDirectOutboundBypass(addr)
}

func netipAddrFromIP(ip net.IP) (netip.Addr, bool) {
	if ip4 := ip.To4(); ip4 != nil {
		return netip.AddrFrom4([4]byte{ip4[0], ip4[1], ip4[2], ip4[3]}), true
	}
	if len(ip) == net.IPv6len {
		var a [16]byte
		copy(a[:], ip)
		return netip.AddrFrom16(a), true
	}
	return netip.Addr{}, false
}
