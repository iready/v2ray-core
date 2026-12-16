package main

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestSanitizeTrojanAndStripDesktopConstructs(t *testing.T) {
	raw := `{
		"log": {"loglevel": "info", "access": "/tmp/a.log"},
		"services": {"tun": {"name": "utun4", "mtu": 1500}},
		"dns": {"servers": ["https://1.1.1.1/dns-query", "223.5.5.5"]},
		"fakedns": [{"ipPool": "198.18.0.0/15", "poolSize": 65535}],
		"inbounds": [
			{"tag": "tbj_in", "protocol": "http", "listen": "0.0.0.0", "port": 1090},
			{"tag": "tun-dns-in", "protocol": "dokodemo-door", "listen": "127.0.0.1", "port": 53535, "settings": {"address": "8.8.8.8", "port": 53, "network": "tcp,udp"}}
		],
		"outbounds": [
			{
				"tag": "sr_jiang",
				"protocol": "trojan",
				"settings": {"servers": [{"address": "203.0.113.10", "port": 10000, "password": "secret"}]},
				"streamSettings": {
					"network": "tcp",
					"security": "tls",
					"sockopt": {"interface": "en0", "mark": 255}
				}
			},
			{"tag": "direct", "protocol": "freedom"}
		],
		"routing": {
			"domainStrategy": "IPIfNonMatch",
			"rules": [
				{"type": "field", "domain": ["geosite:cn"], "outboundTag": "direct"},
				{"type": "field", "ip": ["geoip:cn"], "outboundTag": "direct"}
			]
		}
	}`

	cfg, cleanJSON, summary, err := SanitizeForTVProxy(raw, 10809)
	if err != nil {
		t.Fatalf("SanitizeForTVProxy failed: %v", err)
	}
	if cfg == nil {
		t.Fatal("expected non-nil v2ray core.Config")
	}
	if summary.Tag != "sr_jiang" || summary.Protocol != "trojan" || summary.Address != "203.0.113.10" || summary.Port != 10000 {
		t.Fatalf("unexpected summary: %+v", summary)
	}

	text := string(cleanJSON)
	for _, forbidden := range []string{"services", "fakedns", "geosite", "geoip", `"en0"`, "dokodemo-door", `"mark"`} {
		if strings.Contains(text, forbidden) {
			t.Fatalf("sanitized json still contains %q: %s", forbidden, text)
		}
	}

	var parsed map[string]any
	if err := json.Unmarshal(cleanJSON, &parsed); err != nil {
		t.Fatalf("unmarshal sanitized json: %v", err)
	}
	inbounds := parsed["inbounds"].([]any)
	if len(inbounds) != 1 {
		t.Fatalf("expected 1 inbound, got %d", len(inbounds))
	}
	firstIn := inbounds[0].(map[string]any)
	if firstIn["listen"] != "127.0.0.1" || int(firstIn["port"].(float64)) != 10809 || firstIn["protocol"] != "http" {
		t.Fatalf("unexpected inbound: %+v", firstIn)
	}
}

func TestSanitizeVlessVnext(t *testing.T) {
	raw := `{
		"outbounds": [{
			"protocol": "vless",
			"settings": {"vnext": [{"address": "vless.example.com", "port": 443, "users": [{"id": "00000000-0000-0000-0000-000000000000", "encryption": "none"}]}]},
			"streamSettings": {"network": "ws", "security": "tls"}
		}]
	}`
	_, _, summary, err := SanitizeForTVProxy(raw, 10809)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if summary.Tag != "remote-0" || summary.Protocol != "vless" || summary.Address != "vless.example.com" || summary.Port != 443 {
		t.Fatalf("unexpected vless summary: %+v", summary)
	}
}

func TestSanitizeRejectsLocalOnlyConfig(t *testing.T) {
	raw := `{"outbounds": [{"tag": "direct", "protocol": "freedom"}]}`
	if _, _, _, err := SanitizeForTVProxy(raw, 10809); err == nil {
		t.Fatal("expected error when no remote outbound is present")
	}
}
