package tunctl

import (
	"strings"
	"testing"
)

func TestAnalyzeInterfacesDiagDetectsConflictAndCompetingVPN(t *testing.T) {
	ifaces := []InterfaceDiag{
		{
			Name:  "Ethernet",
			Index: 12,
			MTU:   1500,
			Up:    true,
			IPv4s: []string{"172.19.203.10/24"},
			IPv6s: []string{"2409:8a00:1::10/64"},
		},
		{
			Name:      "utun4",
			Index:     20,
			MTU:       1500,
			Up:        true,
			IPv4s:     []string{"100.127.0.1/30"},
			IsVirtual: true,
		},
		{
			Name:      "Tailscale",
			Index:     25,
			MTU:       1280,
			Up:        true,
			IPv4s:     []string{"100.100.10.2/32"},
			IsVirtual: true,
		},
	}

	// 1. No conflict with 100.127.0.1/30, finds TUN, competing VPN Tailscale, and global IPv6.
	snap := analyzeInterfacesDiag(ifaces, "100.127.0.1", 30, "utun4")
	if !snap.TunInterfaceFound || snap.TunInterfaceName != "utun4" {
		t.Fatalf("expected TUN interface utun4 found, got %+v", snap)
	}
	if len(snap.SubnetConflicts) != 0 {
		t.Fatalf("expected no subnet conflicts, got %v", snap.SubnetConflicts)
	}
	if len(snap.CompetingVPNs) != 1 || !strings.Contains(snap.CompetingVPNs[0], "Tailscale") {
		t.Fatalf("expected Tailscale in CompetingVPNs, got %v", snap.CompetingVPNs)
	}
	if !snap.HasGlobalIPv6 {
		t.Fatal("expected HasGlobalIPv6=true")
	}

	// 2. Overlapping TUN subnet with Ethernet 172.19.203.10/24 must be flagged.
	conflictSnap := analyzeInterfacesDiag(ifaces, "172.19.0.1", 16, "utun4")
	if len(conflictSnap.SubnetConflicts) == 0 || !strings.Contains(conflictSnap.SubnetConflicts[0], "Ethernet") {
		t.Fatalf("expected subnet conflict with Ethernet, got %v", conflictSnap.SubnetConflicts)
	}
}

func TestInspectProxyRulesAndHijackState(t *testing.T) {
	raw := `{
		"services": {"tun": {"tag": "tun-in"}},
		"routing": {"rules": [
			{"type": "field", "inboundTag": ["tun-in"], "domain": ["geosite:gfw"], "outboundTag": "proxy"},
			{"type": "field", "inboundTag": ["tun-in"], "outboundTag": "direct"}
		]}
	}`
	summary := InspectProxyRules(raw)
	if !summary.HasTUNService || !summary.Valid || summary.DomainCount != 1 || len(summary.Geosites) != 1 {
		t.Fatalf("unexpected proxy rule summary: %+v", summary)
	}

	hj := InspectHijackState()
	if hj.Wanted && !hj.Enabled {
		t.Fatalf("inconsistent hijack state: %+v", hj)
	}
}

func TestFindPort53Conflict(t *testing.T) {
	// Own PID and v2ray-helper are expected owners, not conflicts.
	okEntries := []port53Entry{
		{Proto: "UDP", Addr: "127.0.0.1:53", PID: 1001, Proc: "rocket.exe"},
		{Proto: "UDP", Addr: "127.0.0.1:53", PID: 2002, Proc: "v2ray-helper"},
		{Proto: "UDP", Addr: "192.168.1.10:53", PID: 3003, Proc: "other.exe"},
	}
	if got := findPort53Conflict(okEntries, 1001); got != "" {
		t.Fatalf("unexpected conflict: %q", got)
	}

	conflictEntries := append(okEntries, port53Entry{
		Proto: "UDP", Addr: "127.0.0.1:53", PID: 4004, Proc: "svchost.exe",
	})
	got := findPort53Conflict(conflictEntries, 1001)
	if !strings.Contains(got, "4004") || !strings.Contains(got, "svchost.exe") {
		t.Fatalf("expected conflict citing pid 4004 svchost.exe, got %q", got)
	}

	// Wildcard UDP 0.0.0.0:53 (e.g. Windows ICS) coexists safely when own PID holds exact UDP 127.0.0.1:53.
	coexistEntries := []port53Entry{
		{Proto: "TCP", Addr: "127.0.0.1:53", PID: 1001, Proc: "rocket.exe"},
		{Proto: "UDP", Addr: "0.0.0.0:53", PID: 3528, Proc: "svchost.exe"},
		{Proto: "UDP", Addr: "127.0.0.1:53", PID: 1001, Proc: "rocket.exe"},
	}
	if got := findPort53Conflict(coexistEntries, 1001); got != "" {
		t.Fatalf("expected wildcard coexistence with exact loopback to pass, got %q", got)
	}

	// Wildcard UDP 0.0.0.0:53 without own exact UDP 127.0.0.1:53 must still report conflict.
	missingLoopbackEntries := []port53Entry{
		{Proto: "TCP", Addr: "127.0.0.1:53", PID: 1001, Proc: "rocket.exe"},
		{Proto: "UDP", Addr: "0.0.0.0:53", PID: 3528, Proc: "svchost.exe"},
	}
	if got := findPort53Conflict(missingLoopbackEntries, 1001); !strings.Contains(got, "3528") {
		t.Fatalf("expected conflict when own PID lacks exact UDP 127.0.0.1:53, got %q", got)
	}

	// External exact loopback UDP 127.0.0.1:53 must always report conflict.
	exactConflictEntries := []port53Entry{
		{Proto: "UDP", Addr: "127.0.0.1:53", PID: 1001, Proc: "rocket.exe"},
		{Proto: "UDP", Addr: "127.0.0.1:53", PID: 4004, Proc: "svchost.exe"},
	}
	if got := findPort53Conflict(exactConflictEntries, 1001); !strings.Contains(got, "4004") {
		t.Fatalf("expected exact loopback conflict citing pid 4004, got %q", got)
	}
}

func TestDarwinRouteCoversFakeDNS(t *testing.T) {
	tests := []struct {
		name  string
		line  string
		tunIf string
		want  bool
	}{
		{
			name:  "quarter-space 192.0.0/2 on utun4 covers 198.18.0.0/15",
			line:  "192.0.0/2          link#23            USc                 utun4",
			tunIf: "utun4",
			want:  true,
		},
		{
			name:  "half-space 128.0/1 on utun4 covers 198.18.0.0/15",
			line:  "128.0/1            link#23            USc                 utun4",
			tunIf: "utun4",
			want:  true,
		},
		{
			name:  "explicit 198.18/15 route",
			line:  "198.18/15          link#23            USc                 utun4",
			tunIf: "utun4",
			want:  true,
		},
		{
			name:  "192.0.0/2 on wrong interface does not count",
			line:  "192.0.0/2          172.19.203.254     UGSc                en0",
			tunIf: "utun4",
			want:  false,
		},
		{
			name:  "128.0/2 does not cover 198.18.0.0/15",
			line:  "128.0/2            link#23            USc                 utun4",
			tunIf: "utun4",
			want:  false,
		},
		{
			name:  "192.168.0/16 on utun4 does not cover 198.18.0.0/15",
			line:  "192.168.0/16       link#23            USc                 utun4",
			tunIf: "utun4",
			want:  false,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := darwinRouteCoversFakeDNS(tc.line, tc.tunIf); got != tc.want {
				t.Fatalf("darwinRouteCoversFakeDNS(%q, %q) = %v, want %v", tc.line, tc.tunIf, got, tc.want)
			}
		})
	}
}
