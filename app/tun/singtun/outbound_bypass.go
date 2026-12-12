package singtun

import (
	"net/netip"
	"strings"
)

var outboundBypassPrepare func(addr netip.Addr)

// SetOutboundBypassPrepare 在 TUN TCP 分发前调用（由 tunctl 注入直连公网 IP 的 OS bypass）。
func SetOutboundBypassPrepare(fn func(addr netip.Addr)) {
	outboundBypassPrepare = fn
}

func prepareOutboundBypass(addr netip.Addr) {
	if outboundBypassPrepare != nil && addr.IsValid() {
		outboundBypassPrepare(addr)
	}
}

// IsDirectOutboundTag 判断出站是否为直连（freedom/direct）。
func IsDirectOutboundTag(tag string) bool {
	tag = strings.ToLower(strings.TrimSpace(tag))
	return tag == "direct" || tag == "freedom"
}
