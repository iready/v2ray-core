package tunctl

import (
	"net/netip"
	"testing"
)

func TestShouldOSBypassDirectAddr(t *testing.T) {
	cases := []struct {
		addr string
		want bool
	}{
		{"2.20.245.185", true}, // overseas direct (dola-like)
		{"1.1.1.1", true},
		{"114.114.114.114", true}, // public CN resolver-like
		{"198.18.0.1", false},     // FakeDNS
		{"198.18.255.10", false},
		{"127.0.0.1", false},
		{"10.0.0.1", false},
		{"172.19.203.254", false}, // office LAN
		{"192.168.1.1", false},
		{"100.127.0.1", false}, // TUN / CGNAT
		{"0.0.0.0", false},
		{"::1", false},
		{"2001:db8::1", false}, // IPv6 not used for OS host bypass here
	}
	for _, tc := range cases {
		addr, err := netip.ParseAddr(tc.addr)
		if err != nil {
			t.Fatalf("parse %s: %v", tc.addr, err)
		}
		if got := shouldOSBypassDirectAddr(addr); got != tc.want {
			t.Fatalf("shouldOSBypassDirectAddr(%s)=%v want %v", tc.addr, got, tc.want)
		}
	}
}
