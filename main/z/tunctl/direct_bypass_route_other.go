//go:build !darwin

package tunctl

import "net/netip"

func ensureDirectBypassRoute(network, address string) {}

func prepareDirectOutboundBypass(addr netip.Addr) {}

func prepareChinaOutboundBypass(addr netip.Addr) {
	prepareDirectOutboundBypass(addr)
}
