package tunctl

import "testing"

func TestHasValidProxyListRoutes(t *testing.T) {
	tests := []struct {
		name string
		raw  string
		want bool
	}{
		{
			name: "whitelist catch-all proxy rule",
			raw: `{
				"services": {"tun": {"tag": "tun-in"}},
				"routing": {"rules": [
					{"type": "field", "inboundTag": ["tun-in"], "ip": ["geoip:cn"], "outboundTag": "direct"},
					{"type": "field", "inboundTag": ["tun-in"], "outboundTag": "proxy"}
				]}
			}`,
			want: true,
		},
		{
			name: "comma separated inboundTag string",
			raw: `{
				"services": {"tun": {"tag": "tun-in"}},
				"routing": {"rules": [
					{"type": "field", "inboundTag": "tbj_in, tun-in", "domain": ["geosite:gfw"], "outboundTag": "hk"},
					{"type": "field", "inboundTag": ["tun-in"], "outboundTag": "direct"}
				]}
			}`,
			want: true,
		},
		{
			name: "only fakedns pool and direct catch-all is empty",
			raw: `{
				"services": {"tun": {"tag": "tun-in"}},
				"routing": {"rules": [
					{"type": "field", "inboundTag": ["tun-in"], "ip": ["198.18.0.0/15"], "outboundTag": "hk"},
					{"type": "field", "inboundTag": ["tun-in"], "outboundTag": "direct"}
				]}
			}`,
			want: false,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := HasValidProxyListRoutes(tc.raw); got != tc.want {
				t.Fatalf("HasValidProxyListRoutes() = %v, want %v", got, tc.want)
			}
		})
	}
}
