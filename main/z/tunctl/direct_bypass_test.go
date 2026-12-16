package tunctl

import (
	"net/netip"
	"testing"
)

func TestDeriveDirectBypassSetSkipsGeoIP(t *testing.T) {
	raw := `{
		"routing":{"rules":[
			{"inboundTag":["tun-in"],"ip":["geoip:cn"],"network":"udp","port":"443","outboundTag":"direct"},
			{"inboundTag":["tun-in"],"ip":["1.2.3.4"],"outboundTag":"direct"},
			{"inboundTag":["tun-in"],"domain":["full:ntp.aliyun.com"],"outboundTag":"direct"}
		]}
	}`
	got := deriveDirectBypassSet(raw, "tun-in")
	wantPrefix, err := netip.ParsePrefix("1.2.3.4/32")
	if err != nil {
		t.Fatal(err)
	}
	if len(got.Prefixes) != 1 || got.Prefixes[0] != wantPrefix.Masked() {
		t.Fatalf("prefixes=%v want only %s (geoip:cn must not expand into ErrBypass excludes)", got.Prefixes, wantPrefix)
	}
	if len(got.Hosts) != 1 || got.Hosts[0] != "ntp.aliyun.com" {
		t.Fatalf("hosts=%v want ntp.aliyun.com", got.Hosts)
	}
}

func TestDeriveDirectBypassSetRejectsRegexKeywordExtAndIPHosts(t *testing.T) {
	raw := `{
		"routing":{"rules":[
			{"inboundTag":["tun-in"],"domain":[
				"regexp:.*\\.cn$",
				"keyword:taobao",
				"ext:geosite.dat:cn",
				"geosite:cn",
				"dotless:localhost",
				"1.2.3.4",
				"domain:Example.COM.",
				"full:ntp.aliyun.com",
				"api.example.org"
			],"outboundTag":"direct"}
		]}
	}`
	got := deriveDirectBypassSet(raw, "tun-in")
	want := []string{"example.com", "ntp.aliyun.com", "api.example.org"}
	if len(got.Hosts) != len(want) {
		t.Fatalf("hosts=%v want %v", got.Hosts, want)
	}
	for i, w := range want {
		if got.Hosts[i] != w {
			t.Fatalf("hosts[%d]=%q want %q (%v)", i, got.Hosts[i], w, got.Hosts)
		}
	}
}
