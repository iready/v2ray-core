package configmerge

import (
	"encoding/json"
	"testing"

	"github.com/v2fly/v2ray-core/v5/main/z/rvstore"
)

// 命中 TUN 且无 IP 约束的直连规则域名必须进入 cn DNS 优先列表。
func TestDirectRuleDomainsResolveBeforeFakeDNS(t *testing.T) {
	orig := lookupDockerInternalDNS
	lookupDockerInternalDNS = func() string { return "" }
	t.Cleanup(func() { lookupDockerInternalDNS = orig })

	const raw = `{
		"services": {"tun": {"tag": "tun-in"}},
		"outbounds": [
			{"protocol": "trojan", "tag": "proxy"},
			{"protocol": "freedom", "tag": "direct"}
		],
		"routing": {
			"rules": [
				{"type": "field", "domain": ["geosite:gfw"], "outboundTag": "proxy"},
				{"type": "field", "inboundTag": ["tun-in"], "domain": ["www.jetbrains.com", "login.live.com"], "outboundTag": "direct"}
			]
		}
	}`

	out, err := ApplyTunOwnerDNSPolicy(raw, rvstore.TunProfile{})
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]interface{}
	if err := json.Unmarshal([]byte(out), &doc); err != nil {
		t.Fatal(err)
	}
	dns, _ := doc["dns"].(map[string]interface{})
	servers, _ := dns["servers"].([]interface{})
	if len(servers) == 0 {
		t.Fatal("no dns servers")
	}
	cn, _ := servers[0].(map[string]interface{})
	domains, _ := cn["domains"].([]interface{})

	got := make(map[string]bool, len(domains))
	for _, d := range domains {
		got[asString(d)] = true
	}
	for _, want := range []string{"full:www.jetbrains.com", "domain:www.jetbrains.com", "full:login.live.com", "domain:login.live.com"} {
		if !got[want] {
			t.Fatalf("cn dns missing %q; have %v", want, domains)
		}
	}
	// geosite: 不能展开成 full:/domain:
	for _, bad := range []string{"full:geosite:gfw", "domain:geosite:gfw"} {
		if got[bad] {
			t.Fatalf("must not expand geosite token: %q", bad)
		}
	}
}

func TestTUNDirectRuleDomainsScopeAndIPFilter(t *testing.T) {
	doc := map[string]interface{}{
		"routing": map[string]interface{}{
			"rules": []interface{}{
				map[string]interface{}{
					"domain":      []interface{}{"proxy-only.example.com"},
					"outboundTag": "proxy",
				},
				map[string]interface{}{
					"domain":      []interface{}{"blocked.example.com"},
					"outboundTag": "blackhole",
				},
				map[string]interface{}{
					"inboundTag":  "tbj_in,socket_in",
					"domain":      []interface{}{"non-tun.example.com"},
					"outboundTag": "direct",
				},
				map[string]interface{}{
					"inboundTag":  "tbj_in,tun-in",
					"ip":          []interface{}{"127.0.0.1"},
					"domain":      []interface{}{"with-ip.example.com"},
					"outboundTag": "direct",
				},
				map[string]interface{}{
					"inboundTag":  "tbj_in, tun-in",
					"domain":      []interface{}{"direct.example.com"},
					"outboundTag": "direct",
				},
			},
		},
	}
	got := tunDirectRuleDomains(doc, "tun-in")
	if len(got) != 1 || got[0] != "direct.example.com" {
		t.Fatalf("got %v, want [direct.example.com]", got)
	}
}

func TestTUNDirectRuleDomainsTokenFormats(t *testing.T) {
	doc := map[string]interface{}{
		"routing": map[string]interface{}{
			"rules": []interface{}{
				map[string]interface{}{
					"domain": []interface{}{
						"geosite:apple",
						"regexp:.*\\.example\\.com$",
						"keyword:google",
						"1.2.3.4",
						"real.example.com",
						"full:prefixed.example.com",
						"domain:wide.example.com",
					},
					"outboundTag": "direct",
				},
			},
		},
	}
	got := map[string]bool{}
	for _, h := range tunDirectRuleDomains(doc, "tun-in") {
		got[h] = true
	}
	for _, want := range []string{"geosite:apple", "real.example.com", "prefixed.example.com", "wide.example.com"} {
		if !got[want] {
			t.Fatalf("missing %q in %v", want, got)
		}
	}
	if len(got) != 4 {
		t.Fatalf("got %v, want 4 tokens", got)
	}
}

func TestTUNDirectRuleDomainsSkipsRedirectFreedom(t *testing.T) {
	doc := map[string]interface{}{
		"outbounds": []interface{}{
			map[string]interface{}{
				"protocol": "freedom",
				"tag":      "sr_out",
				"settings": map[string]interface{}{"redirect": "127.0.0.1:1234"},
			},
			map[string]interface{}{"protocol": "freedom", "tag": "direct"},
		},
		"routing": map[string]interface{}{
			"rules": []interface{}{
				map[string]interface{}{
					"domain":      []interface{}{"redirect.example.com"},
					"outboundTag": "sr_out",
				},
				map[string]interface{}{
					"domain":      []interface{}{"real.example.com"},
					"outboundTag": "direct",
				},
			},
		},
	}
	got := tunDirectRuleDomains(doc, "tun-in")
	if len(got) != 1 || got[0] != "real.example.com" {
		t.Fatalf("got %v, want [real.example.com]", got)
	}
}

func TestTUNDirectRuleDomainsDedupesAndCustomFreedomTag(t *testing.T) {
	doc := map[string]interface{}{
		"outbounds": []interface{}{
			map[string]interface{}{"protocol": "trojan", "tag": "proxy"},
			map[string]interface{}{"protocol": "freedom", "tag": "my_direct"},
		},
		"routing": map[string]interface{}{
			"rules": []interface{}{
				map[string]interface{}{
					"domain":      []interface{}{"dup.example.com"},
					"outboundTag": "my_direct",
				},
				map[string]interface{}{
					"domains":     []interface{}{"dup.example.com", "custom.example.com"},
					"outboundTag": "my_direct",
				},
				map[string]interface{}{
					"domain":      []interface{}{"proxied.example.com"},
					"outboundTag": "proxy",
				},
			},
		},
	}
	got := tunDirectRuleDomains(doc, "tun-in")
	if len(got) != 2 || got[0] != "dup.example.com" || got[1] != "custom.example.com" {
		t.Fatalf("got %v, want [dup.example.com custom.example.com]", got)
	}
}

func TestTUNProxyRuleDomainsScopeAndFiltering(t *testing.T) {
	doc := map[string]interface{}{
		"outbounds": []interface{}{
			map[string]interface{}{"protocol": "freedom", "tag": "direct"},
			map[string]interface{}{"protocol": "blackhole", "tag": "block"},
			map[string]interface{}{"protocol": "trojan", "tag": "mg_nnn"},
		},
		"routing": map[string]interface{}{
			"rules": []interface{}{
				map[string]interface{}{
					"inboundTag":  "tbj_in",
					"domains":     []interface{}{"tbj-only.example.com"},
					"outboundTag": "mg_nnn",
				},
				map[string]interface{}{
					"inboundTag":  "tun-in",
					"domains":     []interface{}{"geosite:gfw", "openai.com", "geosite:gfw"},
					"outboundTag": "mg_nnn",
				},
				map[string]interface{}{
					"inboundTag":  "tun-in",
					"domains":     []interface{}{"direct.example.com"},
					"outboundTag": "direct",
				},
				map[string]interface{}{
					"inboundTag":  "tun-in",
					"domains":     []interface{}{"ads.example.com"},
					"outboundTag": "block",
				},
			},
		},
	}
	got := tunProxyRuleDomains(doc, "tun-in")
	if len(got) != 2 || got[0] != "geosite:gfw" || got[1] != "openai.com" {
		t.Fatalf("got %v, want [geosite:gfw openai.com]", got)
	}
}
