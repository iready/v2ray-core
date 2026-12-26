package dns

import (
	"testing"

	"github.com/v2fly/v2ray-core/v5/common/net"
)

func TestIsFakeDNSIPs(t *testing.T) {
	if isFakeDNSIPs(nil) {
		t.Fatal("expected false for empty slice")
	}
	if !isFakeDNSIPs([]net.IP{{198, 18, 0, 1}}) {
		t.Fatal("expected true for 198.18.0.1")
	}
	if !isFakeDNSIPs([]net.IP{net.ParseIP("fc00::1")}) {
		t.Fatal("expected true for fc00::1")
	}
	if isFakeDNSIPs([]net.IP{{8, 8, 8, 8}}) {
		t.Fatal("expected false for 8.8.8.8")
	}
}
