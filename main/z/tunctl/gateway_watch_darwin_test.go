//go:build darwin

package tunctl

import "testing"

func TestDarwinExternalVPNClaimingGlobalRoute(t *testing.T) {
	candidates := map[string]struct{}{
		"utun5": {},
	}

	tests := []struct {
		name    string
		netstat string
		want    string
	}{
		{
			name: "split-tunnel OpenVPN only pushes corporate subnets -> coexist (empty)",
			netstat: `
Routing tables

Internet:
Destination        Gateway            Flags               Netif Expire
0/2                link#23            UScg                utun4
default            192.168.1.1        UGScg                 en0
10.8/16            10.8.0.1           UGSc                utun5
172.20.0/24        10.8.0.1           UGSc                utun5
192.0.0/2          link#23            USc                 utun4
`,
			want: "",
		},
		{
			name: "OpenVPN redirect-gateway def1 pushes 0/1 and 128.0/1 -> yield",
			netstat: `
Destination        Gateway            Flags               Netif Expire
0/1                10.8.0.1           UGSc                utun5
0/2                link#23            UScg                utun4
default            192.168.1.1        UGScg                 en0
128.0/1            10.8.0.1           UGSc                utun5
`,
			want: "utun5",
		},
		{
			name: "external VPN claims default route -> yield",
			netstat: `
Destination        Gateway            Flags               Netif Expire
default            10.8.0.1           UGScg               utun5
`,
			want: "utun5",
		},
		{
			name: "external VPN claims /2 quarter route -> yield",
			netstat: `
Destination        Gateway            Flags               Netif Expire
192.0.0/2          link#25            USc                 utun5
`,
			want: "utun5",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := darwinExternalVPNClaimingGlobalRoute(tc.netstat, candidates); got != tc.want {
				t.Fatalf("darwinExternalVPNClaimingGlobalRoute() = %q, want %q", got, tc.want)
			}
		})
	}
}
