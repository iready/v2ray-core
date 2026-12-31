package tunctl

import "testing"

func TestIsEphemeralListenAddr(t *testing.T) {
	cases := []struct {
		addr string
		want bool
	}{
		{"0.0.0.0:0", true},
		{"[::]:0", true},
		{"127.0.0.1:53535", false},
		{"127.0.0.1:1091", false},
		{"0.0.0.0:1080", false},
		{"bad", false},
	}
	for _, tc := range cases {
		if got := isEphemeralListenAddr(tc.addr); got != tc.want {
			t.Fatalf("%s: got %v want %v", tc.addr, got, tc.want)
		}
	}
}

func TestIsLoopbackAddr(t *testing.T) {
	cases := []struct {
		addr string
		want bool
	}{
		{"127.0.0.1:53535", true},
		{"127.0.0.1:0", true},
		{"localhost:53", true},
		{"0.0.0.0:0", false},
		{"8.8.8.8:53", false},
		{"[::1]:53", true},
	}
	for _, tc := range cases {
		if got := isLoopbackAddr(tc.addr); got != tc.want {
			t.Fatalf("%s: got %v want %v", tc.addr, got, tc.want)
		}
	}
}

func TestDialBindCacheFollowsUpdate(t *testing.T) {
	t.Cleanup(DisableDialBind)
	DisableDialBind()

	bindIfaceMu.Lock()
	bindIfaceManual = ""
	bindIfaceAuto = true
	bindIfaceSnap = "en0"
	bindIfaceMu.Unlock()

	EnableDialBind("en0")
	if got := getDialBindIface(); got != "en0" {
		t.Fatalf("seed: got %q", got)
	}
	onDialBindIfaceUpdate("en1")
	if got := getDialBindIface(); got != "en1" {
		t.Fatalf("after update: got %q", got)
	}
	if got := CurrentBindInterface(); got != "en1" {
		t.Fatalf("CurrentBindInterface: got %q", got)
	}
	onDialBindIfaceUpdate("")
	if got := getDialBindIface(); got != "" {
		t.Fatalf("empty update should clear bind iface: got %q", got)
	}
	bindIfaceMu.RLock()
	snap := bindIfaceSnap
	bindIfaceMu.RUnlock()
	if snap != "" {
		t.Fatalf("empty update should clear auto bind snap: got %q", snap)
	}
	onDialBindIfaceUpdate("en2")
	if got := getDialBindIface(); got != "en2" {
		t.Fatalf("after recover: got %q", got)
	}
	for _, virt := range []string{"utun4", "utun5", "tun0", "tap0", "wg0", "OpenVPN Wintun", "OpenVPN TAP-Windows6"} {
		onDialBindIfaceUpdate(virt)
		if got := getDialBindIface(); got != "en2" {
			t.Fatalf("virtual iface %q must not hijack bind iface: got %q", virt, got)
		}
	}
}

func TestIsVirtualBindIfaceName(t *testing.T) {
	virtual := []string{
		"utun0", "utun4", "tun0", "tap0", "wg0", "ipsec0", "tailscale0",
		"OpenVPN Wintun", "OpenVPN Data Channel Offload", "WireGuard Tunnel",
		"awdl0", "bridge0",
		"vEthernet (WSL)", "vEthernet (Default Switch)",
		"VMware Network Adapter VMnet8", "VirtualBox Host-Only Network",
		"Clash", "Sangfor SSL VPN", "docker0",
	}
	for _, name := range virtual {
		if !isVirtualBindIfaceName(name) {
			t.Fatalf("%q should be treated as virtual", name)
		}
	}
	physical := []string{"en0", "en1", "eth0", "wlan0", "Ethernet", "Wi-Fi", "以太网", "WLAN"}
	for _, name := range physical {
		if isVirtualBindIfaceName(name) {
			t.Fatalf("%q should be treated as physical", name)
		}
	}
}

func TestLanBypassSkipsTunSubnet(t *testing.T) {
	for _, cidr := range lanBypassNetworks() {
		if cidr == "100.127.0.0/16" || cidr == "100.64.0.0/10" {
			t.Fatalf("lan bypass must not cover TUN subnet, got %s", cidr)
		}
	}
	found172 := false
	for _, cidr := range lanBypassNetworks() {
		if cidr == "172.16.0.0/12" {
			found172 = true
			break
		}
	}
	if !found172 {
		t.Fatal("lan bypass must cover 172.16.0.0/12 so office 172.19.x stays direct")
	}
}
