package configmerge

import (
	"encoding/json"
	"testing"
)

func TestApplyTunOwnerPolicyFakeDNSHasDedicatedProxyRule(t *testing.T) {
	raw := `{
		"services": {"tun": {"tag": "tun-in"}},
		"outbounds": [
			{"protocol": "vmess", "tag": "proxy"},
			{"protocol": "freedom", "tag": "direct"}
		],
		"routing": {
			"rules": [
				{"type": "field", "domain": ["geosite:gfw"], "outboundTag": "proxy"},
				{"type": "field", "inboundTag": ["tun-in"], "ip": ["geoip:!cn"], "domain": ["geosite:gfw"], "outboundTag": "proxy"},
				{"type": "field", "inboundTag": ["tun-in"], "outboundTag": "direct"}
			]
		}
	}`
	out, err := ApplyTunOwnerPolicy(raw)
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]interface{}
	if err := json.Unmarshal([]byte(out), &doc); err != nil {
		t.Fatal(err)
	}
	routing, _ := doc["routing"].(map[string]interface{})
	rules, _ := routing["rules"].([]interface{})
	if !hasTunFakeDNSProxyRule(rules, "tun-in", "proxy") {
		t.Fatalf("missing dedicated FakeDNS proxy rule in %s", out)
	}
	for _, item := range rules {
		rule, _ := item.(map[string]interface{})
		if !ruleHasIP(rule, tunFakeDNSPool) {
			continue
		}
		if rule["domain"] != nil || rule["domains"] != nil {
			t.Fatalf("FakeDNS pool must not share a domain-constrained rule: %+v", rule)
		}
	}
}

func TestDirectFreedomResolvesForReal(t *testing.T) {
	raw := `{
		"services": {"tun": {"tag": "tun-in"}},
		"outbounds": [
			{"protocol": "freedom", "tag": "direct", "settings": {}},
			{"protocol": "freedom", "tag": "keep", "settings": {"domainStrategy": "UseIP"}},
			{"protocol": "freedom", "tag": "fwd", "settings": {"redirect": "127.0.0.1:1"}},
			{"protocol": "vmess", "tag": "proxy"}
		]
	}`
	out, err := ApplyTunOwnerPolicy(raw)
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]interface{}
	if err := json.Unmarshal([]byte(out), &doc); err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, item := range doc["outbounds"].([]interface{}) {
		ob := item.(map[string]interface{})
		settings, _ := ob["settings"].(map[string]interface{})
		got[asString(ob["tag"])] = asString(settings["domainStrategy"])
	}
	if got["direct"] != "UseIPv4" {
		t.Fatalf("direct domainStrategy=%q, want UseIPv4", got["direct"])
	}
	if got["keep"] != "UseIP" {
		t.Fatalf("keep domainStrategy=%q, want UseIP", got["keep"])
	}
	if got["fwd"] != "" {
		t.Fatalf("redirect freedom domainStrategy=%q, want empty", got["fwd"])
	}
	if got["proxy"] != "" {
		t.Fatalf("proxy domainStrategy=%q, want empty", got["proxy"])
	}
}

// 服务端常显式下发 AsIs。AsIs 表示「不解析、直接用传入地址」，
// 而 TUN 传入的正是 FakeDNS 假 IP —— 直连会拿着它真拨号直到超时。
// 所以 AsIs 必须被改成 UseIPv4；已经是 UseIP 的保持不动。
func TestDirectFreedomOverridesAsIs(t *testing.T) {
	raw := `{
		"services": {"tun": {"tag": "tun-in"}},
		"outbounds": [
			{"protocol": "freedom", "tag": "direct", "settings": {"domainStrategy": "AsIs"}},
			{"protocol": "freedom", "tag": "keep", "settings": {"domainStrategy": "UseIP"}}
		]
	}`
	out, err := ApplyTunOwnerPolicy(raw)
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]interface{}
	if err := json.Unmarshal([]byte(out), &doc); err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, item := range doc["outbounds"].([]interface{}) {
		ob := item.(map[string]interface{})
		settings, _ := ob["settings"].(map[string]interface{})
		got[asString(ob["tag"])] = asString(settings["domainStrategy"])
	}
	if got["direct"] != "UseIPv4" {
		t.Fatalf("AsIs direct must become UseIPv4, got %q", got["direct"])
	}
	if got["keep"] != "UseIP" {
		t.Fatalf("explicit UseIP must be kept, got %q", got["keep"])
	}
}

func TestCNQUICGoesDirectBeforeBlackhole(t *testing.T) {
	raw := `{
		"services": {"tun": {"tag": "tun-in"}},
		"outbounds": [
			{"protocol": "vmess", "tag": "proxy"},
			{"protocol": "freedom", "tag": "direct"}
		],
		"routing": {"rules": [
			{"type": "field", "domain": ["geosite:gfw"], "outboundTag": "proxy"}
		]}
	}`
	once, err := ApplyTunOwnerPolicy(raw)
	if err != nil {
		t.Fatal(err)
	}
	twice, err := ApplyTunOwnerPolicy(once)
	if err != nil {
		t.Fatal(err)
	}
	directAt, blockAt := quicRuleIndexes(t, twice)
	if directAt < 0 || blockAt < 0 || directAt >= blockAt {
		t.Fatalf("cn quic direct=%d blackhole=%d, want direct first", directAt, blockAt)
	}
	if a, b := quicRuleIndexes(t, once); a != directAt || b != blockAt {
		t.Fatalf("rule moved on second apply: once %d,%d twice %d,%d", a, b, directAt, blockAt)
	}
}

func TestApplyTunOwnerPolicyModeARemovesNonCNProxyAndSetsOverrideAccessLogDest(t *testing.T) {
	raw := `{
		"services": {"tun": {"tag": "tun-in"}},
		"outbounds": [
			{"protocol": "trojan", "tag": "proxy"},
			{"protocol": "freedom", "tag": "direct"}
		],
		"routing": {
			"rules": [
				{"type": "field", "inboundTag": "tun-in", "domains": ["geosite:gfw"], "outboundTag": "proxy"}
			]
		}
	}`
	out, err := ApplyTunOwnerPolicy(raw)
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]interface{}
	if err := json.Unmarshal([]byte(out), &doc); err != nil {
		t.Fatal(err)
	}
	routing, _ := doc["routing"].(map[string]interface{})
	rules, _ := routing["rules"].([]interface{})
	for _, item := range rules {
		rule, _ := item.(map[string]interface{})
		if ruleHasIP(rule, "geoip:!cn") {
			t.Fatalf("Mode A must not inject geoip:!cn -> proxy rule: %+v", rule)
		}
	}
	policy, _ := doc["policy"].(map[string]interface{})
	system, _ := policy["system"].(map[string]interface{})
	if system["overrideAccessLogDest"] != true {
		t.Fatalf("overrideAccessLogDest=%v want true", system["overrideAccessLogDest"])
	}
}

func TestRuleMatchesInboundCommaSeparated(t *testing.T) {
	rule := map[string]interface{}{"inboundTag": "tbj_in, in_2, tun-in"}
	if !ruleMatchesInbound(rule, "tun-in") {
		t.Fatal("expected comma-separated inboundTag to match tun-in")
	}
	if ruleMatchesInbound(rule, "other") {
		t.Fatal("unexpected match for other")
	}
}

func quicRuleIndexes(t *testing.T, raw string) (directAt, blockAt int) {
	t.Helper()
	var doc map[string]interface{}
	if err := json.Unmarshal([]byte(raw), &doc); err != nil {
		t.Fatal(err)
	}
	routing, _ := doc["routing"].(map[string]interface{})
	rules, _ := routing["rules"].([]interface{})
	directAt, blockAt = -1, -1
	for i, item := range rules {
		rule, _ := item.(map[string]interface{})
		if !isTunQUICRule(rule, "tun-in") {
			continue
		}
		switch asString(rule["outboundTag"]) {
		case "direct":
			if !ruleHasIP(rule, "geoip:cn") {
				t.Fatalf("direct quic rule missing geoip:cn: %+v", rule)
			}
			directAt = i
		case "blackhole":
			blockAt = i
		}
	}
	return directAt, blockAt
}

func TestEnsureDefaultTunSniffingCanonicalCamelCaseAndMetadataFalse(t *testing.T) {
	raw := `{
		"services": {
			"tun": {
				"tag": "tun-in",
				"sniffingSettings": {
					"enabled": true,
					"destinationOverride": ["http", "tls"]
				}
			}
		},
		"outbounds": [
			{"protocol": "trojan", "tag": "proxy"},
			{"protocol": "freedom", "tag": "direct"}
		]
	}`
	once, err := ApplyTunOwnerPolicy(raw)
	if err != nil {
		t.Fatal(err)
	}
	twice, err := ApplyTunOwnerPolicy(once)
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]interface{}
	if err := json.Unmarshal([]byte(twice), &doc); err != nil {
		t.Fatal(err)
	}
	services := doc["services"].(map[string]interface{})
	tun := services["tun"].(map[string]interface{})
	if _, hasSnake := tun["sniffing_settings"]; hasSnake {
		t.Fatalf("unexpected snake_case sniffing_settings in %s", twice)
	}
	sniff, ok := tun["sniffingSettings"].(map[string]interface{})
	if !ok {
		t.Fatalf("missing sniffingSettings in %s", twice)
	}
	if _, hasSnake := sniff["destination_override"]; hasSnake {
		t.Fatalf("unexpected snake_case destination_override in %s", twice)
	}
	if _, hasDest := sniff["destOverride"]; hasDest {
		t.Fatalf("unexpected destOverride in %s", twice)
	}
	if _, hasMetaSnake := sniff["metadata_only"]; hasMetaSnake {
		t.Fatalf("unexpected snake_case metadata_only in %s", twice)
	}
	if sniff["metadataOnly"] != false {
		t.Fatalf("metadataOnly=%v want false", sniff["metadataOnly"])
	}
	gotOverride, _ := sniff["destinationOverride"].([]interface{})
	want := []string{"fakedns", "http", "tls"}
	if len(gotOverride) != len(want) {
		t.Fatalf("destinationOverride=%v want %v", gotOverride, want)
	}
	for i, w := range want {
		if asString(gotOverride[i]) != w {
			t.Fatalf("destinationOverride[%d]=%q want %q (%v)", i, asString(gotOverride[i]), w, gotOverride)
		}
	}
}

func TestEnsureDefaultTunSniffingMigratesLegacyKeys(t *testing.T) {
	raw := `{
		"services": {
			"tun": {
				"tag": "tun-in",
				"sniffing_settings": {
					"enabled": false,
					"metadata_only": true,
					"destOverride": ["tls", "FakeDNS", "http", "TLS"]
				}
			}
		},
		"outbounds": [
			{"protocol": "freedom", "tag": "direct"}
		]
	}`
	out, err := ApplyTunOwnerPolicy(raw)
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]interface{}
	if err := json.Unmarshal([]byte(out), &doc); err != nil {
		t.Fatal(err)
	}
	tun := doc["services"].(map[string]interface{})["tun"].(map[string]interface{})
	if _, hasSnake := tun["sniffing_settings"]; hasSnake {
		t.Fatalf("sniffing_settings should be removed: %s", out)
	}
	sniff := tun["sniffingSettings"].(map[string]interface{})
	if sniff["enabled"] != true || sniff["metadataOnly"] != false {
		t.Fatalf("unexpected sniffingSettings flags: %+v", sniff)
	}
	for _, bad := range []string{"destination_override", "destOverride", "metadata_only"} {
		if _, ok := sniff[bad]; ok {
			t.Fatalf("legacy key %q not cleaned up: %+v", bad, sniff)
		}
	}
	gotOverride, _ := sniff["destinationOverride"].([]interface{})
	if len(gotOverride) != 3 {
		t.Fatalf("expected deduplicated [tls FakeDNS http], got %v", gotOverride)
	}
}

func TestTunRoutesForeignIPToProxy(t *testing.T) {
	cases := []struct {
		name string
		raw  string
		want bool
	}{
		{
			name: "pure mode A proxy_list",
			raw: `{
				"services": {"tun": {"tag": "tun-in"}},
				"outbounds": [{"protocol": "trojan", "tag": "sr_jiang"}, {"protocol": "freedom", "tag": "direct"}],
				"routing": {"rules": [
					{"type": "field", "inboundTag": "tun-in", "domains": ["geosite:gfw"], "outboundTag": "sr_jiang"},
					{"type": "field", "inboundTag": ["tun-in"], "ip": ["198.18.0.0/15"], "outboundTag": "sr_jiang"},
					{"type": "field", "inboundTag": ["tun-in"], "outboundTag": "direct"}
				]}
			}`,
			want: false,
		},
		{
			name: "geoip not cn before catch-all direct",
			raw: `{
				"services": {"tun": {"tag": "tun-in"}},
				"outbounds": [{"protocol": "trojan", "tag": "sr_jiang"}, {"protocol": "freedom", "tag": "direct"}],
				"routing": {"rules": [
					{"type": "field", "inboundTag": ["tun-in"], "ip": ["geoip:!cn"], "outboundTag": "sr_jiang"},
					{"type": "field", "inboundTag": ["tun-in"], "outboundTag": "direct"}
				]}
			}`,
			want: true,
		},
		{
			name: "geoip not cn AND domain constraint cannot match bare IP",
			raw: `{
				"services": {"tun": {"tag": "tun-in"}},
				"outbounds": [{"protocol": "trojan", "tag": "sr_jiang"}, {"protocol": "freedom", "tag": "direct"}],
				"routing": {"rules": [
					{"type": "field", "inboundTag": ["tun-in"], "ip": ["geoip:!cn"], "domain": ["geosite:gfw"], "outboundTag": "sr_jiang"},
					{"type": "field", "inboundTag": ["tun-in"], "outboundTag": "direct"}
				]}
			}`,
			want: false,
		},
		{
			name: "geoip not cn placed after catch-all direct",
			raw: `{
				"services": {"tun": {"tag": "tun-in"}},
				"outbounds": [{"protocol": "trojan", "tag": "sr_jiang"}, {"protocol": "freedom", "tag": "direct"}],
				"routing": {"rules": [
					{"type": "field", "inboundTag": ["tun-in"], "outboundTag": "direct"},
					{"type": "field", "inboundTag": ["tun-in"], "ip": ["geoip:!cn"], "outboundTag": "sr_jiang"}
				]}
			}`,
			want: false,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := TunRoutesForeignIPToProxy(tc.raw); got != tc.want {
				t.Fatalf("TunRoutesForeignIPToProxy()=%v want %v", got, tc.want)
			}
		})
	}
}

func TestApplyTunOwnerPolicyWhitelistDoesNotAppendDirectCatchAllAndSupportsCommaInbound(t *testing.T) {
	raw := `{
		"services": {"tun": {"tag": "tun-in"}},
		"outbounds": [
			{"protocol": "trojan", "tag": "proxy"},
			{"protocol": "freedom", "tag": "direct"}
		],
		"routing": {
			"rules": [
				{"type": "field", "inboundTag": ["tbj_in, tun-in"], "ip": ["geoip:cn"], "outboundTag": "direct"},
				{"type": "field", "inboundTag": ["tbj_in, tun-in"], "outboundTag": "proxy"}
			]
		}
	}`
	out, err := ApplyTunOwnerPolicy(raw)
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]interface{}
	if err := json.Unmarshal([]byte(out), &doc); err != nil {
		t.Fatal(err)
	}
	routing, _ := doc["routing"].(map[string]interface{})
	rules, _ := routing["rules"].([]interface{})
	if hasTunCatchAllDirect(rules, "tun-in", "direct") {
		t.Fatalf("whitelist config should not gain trailing catch-all direct rule: %s", out)
	}
	if !hasTunFakeDNSProxyRule(rules, "tun-in", "proxy") {
		t.Fatalf("expected FakeDNS proxy rule targeting whitelist proxy outbound: %s", out)
	}
}

func TestApplyTunOwnerPolicyNumericPortNotTreatedAsCatchAll(t *testing.T) {
	raw := `{
		"services": {"tun": {"tag": "tun-in"}},
		"outbounds": [
			{"protocol": "freedom", "tag": "direct"},
			{"protocol": "trojan", "tag": "proxy"}
		],
		"routing": {
			"rules": [
				{"type": "field", "domains": [], "outboundTag": "dns-out", "port": 53},
				{"type": "field", "inboundTag": "tun-in", "domains": ["geosite:gfw"], "outboundTag": "proxy"}
			]
		}
	}`
	out, err := ApplyTunOwnerPolicy(raw)
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]interface{}
	if err := json.Unmarshal([]byte(out), &doc); err != nil {
		t.Fatal(err)
	}
	rules := doc["routing"].(map[string]interface{})["rules"].([]interface{})
	if len(rules) < 2 {
		t.Fatalf("unexpected rules len=%d: %s", len(rules), out)
	}
	last := rules[len(rules)-1].(map[string]interface{})
	if asString(last["outboundTag"]) != "direct" || !ruleMatchesInbound(last, "tun-in") || portAsString(last["port"]) != "" {
		t.Fatalf("expected trailing catch-all direct rule for tun-in, got last=%+v", last)
	}
	prev := rules[len(rules)-2].(map[string]interface{})
	if asString(prev["outboundTag"]) != "proxy" || !ruleHasIP(prev, tunFakeDNSPool) {
		t.Fatalf("expected FakeDNS proxy rule immediately before trailing catch-all direct, got prev=%+v", prev)
	}
}
