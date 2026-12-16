package singtun

import (
	"context"
	"net/netip"
	"testing"

	v2net "github.com/v2fly/v2ray-core/v5/common/net"
	"github.com/v2fly/v2ray-core/v5/common/session"
)

func TestWithDNSHijackHonorsBypassAddresses(t *testing.T) {
	globalBypassCache.clear()
	t.Cleanup(globalBypassCache.clear)

	tunAddr := netip.MustParseAddr("100.127.0.1")
	excludes := []netip.Prefix{
		netip.MustParsePrefix("10.0.0.0/8"),
		netip.MustParsePrefix("223.6.6.6/32"),
	}
	h := NewHandler(
		context.Background(),
		nil,
		nil,
		nil,
		nil,
		ConfigInput{Tag: "tun-in"},
		excludes,
		[]string{"119.29.29.29"},
		[]netip.Addr{tunAddr},
	)

	// Bypassed custom/internal DNS resolvers must NOT be forced to dns-out.
	for _, ip := range []string{"119.29.29.29", "223.6.6.6", "10.0.0.53"} {
		dest := v2net.UDPDestination(v2net.ParseAddress(ip), 53)
		outCtx := h.withDNSHijack(context.Background(), dest)
		if got := session.GetForcedOutboundTagFromContext(outCtx); got != "" {
			t.Fatalf("bypass DNS %s:53 forced outbound = %q, want empty", ip, got)
		}
	}

	// TUN interface IP and non-bypass public DNS MUST be forced to dns-out.
	for _, ip := range []string{"100.127.0.1", "8.8.8.8"} {
		dest := v2net.UDPDestination(v2net.ParseAddress(ip), 53)
		outCtx := h.withDNSHijack(context.Background(), dest)
		if got := session.GetForcedOutboundTagFromContext(outCtx); got != TunDNSOutboundTag {
			t.Fatalf("hijacked DNS %s:53 forced outbound = %q, want %q", ip, got, TunDNSOutboundTag)
		}
	}
}
