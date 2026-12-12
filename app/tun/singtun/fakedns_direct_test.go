package singtun

import (
	"net/netip"
	"testing"
)

// 假 IP 判定必须覆盖 FakeDNS 池，且不能误伤真实地址。
func TestIsFakeDNSAddr(t *testing.T) {
	cases := []struct {
		addr string
		want bool
	}{
		{"198.18.0.1", true},
		{"198.18.0.10", true},
		{"198.18.255.254", true},
		{"198.19.0.1", true},
		{"183.61.248.73", false},
		{"113.240.66.139", false},
		{"100.127.0.1", false},
		{"172.19.0.1", false},
		{"127.0.0.1", false},
		{"223.5.5.5", false},
	}
	for _, tc := range cases {
		addr := netip.MustParseAddr(tc.addr)
		if got := IsFakeDNSAddr(addr); got != tc.want {
			t.Fatalf("IsFakeDNSAddr(%s)=%v want %v", tc.addr, got, tc.want)
		}
	}
}
