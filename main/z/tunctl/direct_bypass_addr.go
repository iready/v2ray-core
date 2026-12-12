package tunctl

import (
	"net/netip"

	"github.com/v2fly/v2ray-core/v5/app/tun/singtun"
)

// cgnatPrefix RFC 6598 共享地址空间（含本仓库 DefaultTunIPv4 100.127.0.1）。
// Go netip.IsPrivate 不含此段，必须单独排除，避免给 TUN 地址写系统绕行。
var cgnatPrefix = netip.MustParsePrefix("100.64.0.0/10")

// shouldOSBypassDirectAddr 直连出站可写系统主机绕行的地址：
// 仅公网 IPv4；FakeDNS / 私网 / CGNAT / 回环等必须留在用户态或走已有 exclude。
func shouldOSBypassDirectAddr(addr netip.Addr) bool {
	if !addr.IsValid() || !addr.Is4() {
		return false
	}
	if singtun.IsFakeDNSAddr(addr) {
		return false
	}
	if addr.IsLoopback() || addr.IsPrivate() || addr.IsLinkLocalUnicast() || addr.IsMulticast() || addr.IsUnspecified() {
		return false
	}
	if cgnatPrefix.Contains(addr) {
		return false
	}
	return true
}
