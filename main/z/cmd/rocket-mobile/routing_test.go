package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"

	core "github.com/v2fly/v2ray-core/v5"
	"github.com/v2fly/v2ray-core/v5/app/tun/singtun"
	v2dns "github.com/v2fly/v2ray-core/v5/features/dns"
	"github.com/v2fly/v2ray-core/v5/main/z/rvstore"
)

const testMobileConfig = `{
	"inbounds": [
		{"tag": "priv-dns", "listen": "127.0.0.1", "port": 53, "protocol": "dokodemo-door", "settings": {"address": "8.8.8.8", "port": 53}},
		{"tag": "priv-http", "listen": "127.0.0.1", "port": 80, "protocol": "http"},
		{"tag": "map-8080", "listen": "127.0.0.1", "port": 8080, "protocol": "dokodemo-door", "settings": {"address": "10.0.0.2", "port": 9000}},
		{"tag": "socks-in", "listen": "127.0.0.1", "port": 10808, "protocol": "socks"}
	],
	"reverse": {
		"bridges": [
			{"tag": "bridge-in", "domain": "internal.example.com"}
		]
	},
	"outbounds": [
		{
			"tag": "node-a",
			"protocol": "trojan",
			"settings": {"servers": [{"address": "a.example.com", "port": 443}]},
			"streamSettings": {"network": "tcp", "sockopt": {"interface": "eth0", "mark": 255, "tproxy": "tproxy"}}
		},
		{
			"tag": "node-b",
			"protocol": "vless",
			"settings": {"vnext": [{"address": "b.example.com", "port": 8443}]},
			"streamSettings": {"network": "ws", "sockopt": {"interface": "wlan0", "tcpFastOpen": true}}
		},
		{"tag": "direct", "protocol": "freedom", "settings": {}}
	],
	"routing": {
		"rules": [
			{"type": "field", "domain": ["geosite:gfw"], "outboundTag": "node-a"}
		]
	}
}`

func parseDoc(t *testing.T, raw string) map[string]any {
	t.Helper()
	var doc map[string]any
	if err := json.Unmarshal([]byte(raw), &doc); err != nil {
		t.Fatalf("unmarshal merged json: %v\n%s", err, raw)
	}
	return doc
}

func TestPrepareMobileServerJSONStripsSockoptAndPrivilegedInbounds(t *testing.T) {
	origEuid := currentEuid
	currentEuid = func() int { return 10042 }
	t.Cleanup(func() { currentEuid = origEuid })
	singtun.SetFileDescriptorProvider(func() (int, error) { return 9, nil })
	t.Cleanup(func() { singtun.SetFileDescriptorProvider(nil) })

	merged, nodes, mappings, err := PrepareMobileServerJSON(testMobileConfig, true, RouteModeBlacklist, "")
	if err != nil {
		t.Fatal(err)
	}
	if len(nodes) != 2 || nodes[0].Tag != "node-a" || nodes[1].Tag != "node-b" {
		t.Fatalf("unexpected nodes: %+v", nodes)
	}
	if len(mappings) != 5 {
		t.Fatalf("expected 5 mappings extracted before port stripping, got %d: %+v", len(mappings), mappings)
	}

	doc := parseDoc(t, merged)
	outbounds := doc["outbounds"].([]any)
	for _, entry := range outbounds {
		ob := entry.(map[string]any)
		stream, _ := ob["streamSettings"].(map[string]any)
		if stream == nil {
			continue
		}
		sockopt, _ := stream["sockopt"].(map[string]any)
		if sockopt == nil {
			continue
		}
		for _, banned := range []string{"interface", "mark", "tproxy"} {
			if _, has := sockopt[banned]; has {
				t.Fatalf("outbound %s still has sockopt.%s", ob["tag"], banned)
			}
		}
	}
	// Verify unrelated sockopt field is preserved on node-b.
	nodeB := outbounds[1].(map[string]any)
	if nodeB["streamSettings"].(map[string]any)["sockopt"].(map[string]any)["tcpFastOpen"] != true {
		t.Fatalf("expected tcpFastOpen to remain on node-b: %+v", nodeB)
	}

	// Privileged ports (<1024) must be stripped when non-root.
	inbounds := doc["inbounds"].([]any)
	for _, entry := range inbounds {
		in := entry.(map[string]any)
		port := asInt(in["port"])
		if port > 0 && port < 1024 {
			t.Fatalf("privileged inbound not stripped: %+v", in)
		}
	}
	if len(inbounds) != 2 {
		t.Fatalf("expected 2 non-privileged inbounds, got %d: %+v", len(inbounds), inbounds)
	}
}

func TestPrepareMobileServerJSONBlacklistAndSelectedOutbound(t *testing.T) {
	singtun.SetFileDescriptorProvider(func() (int, error) { return 9, nil })
	t.Cleanup(func() { singtun.SetFileDescriptorProvider(nil) })

	merged, _, _, err := PrepareMobileServerJSON(testMobileConfig, true, RouteModeBlacklist, "node-b")
	if err != nil {
		t.Fatal(err)
	}
	doc := parseDoc(t, merged)
	rules := doc["routing"].(map[string]any)["rules"].([]any)

	foundGfwToB := false
	foundCatchAllDirect := false
	for _, entry := range rules {
		r := entry.(map[string]any)
		if asString(r["outboundTag"]) == "node-a" {
			t.Fatalf("rule still points to node-a after selecting node-b: %+v", r)
		}
		if domains, ok := r["domain"].([]any); ok && len(domains) == 1 && asString(domains[0]) == "geosite:gfw" {
			if asString(r["outboundTag"]) == "node-b" {
				foundGfwToB = true
			}
		}
		if isUnconditionalTunDirectRule(r, "tun-in", "direct") {
			foundCatchAllDirect = true
		}
	}
	if !foundGfwToB {
		t.Fatalf("expected geosite:gfw rule rewritten to node-b: %+v", rules)
	}
	if !foundCatchAllDirect {
		t.Fatalf("blacklist mode must retain unconditional tun-in -> direct rule: %+v", rules)
	}
}

func TestPrepareMobileServerJSONWhitelistMode(t *testing.T) {
	singtun.SetFileDescriptorProvider(func() (int, error) { return 9, nil })
	t.Cleanup(func() { singtun.SetFileDescriptorProvider(nil) })

	merged, _, _, err := PrepareMobileServerJSON(testMobileConfig, true, RouteModeWhitelist, "node-b")
	if err != nil {
		t.Fatal(err)
	}
	doc := parseDoc(t, merged)
	rules := doc["routing"].(map[string]any)["rules"].([]any)

	hasCNDomainDirect := false
	hasCNIPDirect := false
	hasCatchAllProxy := false
	for _, entry := range rules {
		r := entry.(map[string]any)
		if isUnconditionalTunDirectRule(r, "tun-in", "direct") {
			t.Fatalf("whitelist mode must remove unconditional tun-in -> direct rule: %+v", r)
		}
		if !ruleMatchesInboundTag(r, "tun-in") {
			continue
		}
		if asString(r["outboundTag"]) == "direct" {
			if domains, ok := r["domain"].([]any); ok {
				for _, d := range domains {
					if asString(d) == "geosite:cn" {
						hasCNDomainDirect = true
					}
				}
			}
			if ips, ok := r["ip"].([]any); ok {
				for _, ip := range ips {
					if asString(ip) == "geoip:cn" {
						hasCNIPDirect = true
					}
				}
			}
		}
		if asString(r["outboundTag"]) == "node-b" && !hasNonEmpty(r["domain"]) && !hasNonEmpty(r["ip"]) && !hasNonEmpty(r["port"]) && !hasNonEmpty(r["network"]) {
			hasCatchAllProxy = true
		}
	}
	if !hasCNDomainDirect || !hasCNIPDirect || !hasCatchAllProxy {
		t.Fatalf("whitelist missing rules: cnDomain=%v cnIP=%v catchAll=%v rules=%+v", hasCNDomainDirect, hasCNIPDirect, hasCatchAllProxy, rules)
	}
}

func TestPrepareMobileServerJSONGlobalMode(t *testing.T) {
	singtun.SetFileDescriptorProvider(func() (int, error) { return 9, nil })
	t.Cleanup(func() { singtun.SetFileDescriptorProvider(nil) })

	merged, _, _, err := PrepareMobileServerJSON(testMobileConfig, true, RouteModeGlobal, "node-b")
	if err != nil {
		t.Fatal(err)
	}
	doc := parseDoc(t, merged)
	rules := doc["routing"].(map[string]any)["rules"].([]any)

	hasCatchAllProxy := false
	for _, entry := range rules {
		r := entry.(map[string]any)
		if isUnconditionalTunDirectRule(r, "tun-in", "direct") {
			t.Fatalf("global mode must remove unconditional tun-in -> direct rule: %+v", r)
		}
		if ruleMatchesInboundTag(r, "tun-in") && asString(r["outboundTag"]) == "node-b" && !hasNonEmpty(r["domain"]) && !hasNonEmpty(r["ip"]) && !hasNonEmpty(r["port"]) && !hasNonEmpty(r["network"]) {
			hasCatchAllProxy = true
		}
	}
	if !hasCatchAllProxy {
		t.Fatalf("global mode missing unconditional tun-in -> node-b rule: %+v", rules)
	}

	// Verify FakeDNS domains set to geosite:geolocation-!cn.
	dnsServers := doc["dns"].(map[string]any)["servers"].([]any)
	foundFake := false
	for _, entry := range dnsServers {
		srv := entry.(map[string]any)
		if asString(srv["address"]) == "fakedns" {
			domains := srv["domains"].([]any)
			if len(domains) == 1 && asString(domains[0]) == "geosite:geolocation-!cn" {
				foundFake = true
			} else {
				t.Fatalf("global mode fakedns domains=%+v want [geosite:geolocation-!cn]", domains)
			}
		}
	}
	if !foundFake {
		t.Fatalf("global mode missing fakedns dns server entry: %+v", dnsServers)
	}
}

func TestLoadConfigUsesEmbeddedGeoData(t *testing.T) {
	singtun.SetFileDescriptorProvider(func() (int, error) { return 0, nil })
	t.Cleanup(func() { singtun.SetFileDescriptorProvider(nil) })

	const sample = `{
		"log": {"access": "d:/zyq.log", "error": "d:/zyq_err.log", "loglevel": "info"},
		"inbounds": [
			{"tag": "socks-in", "listen": "127.0.0.1", "port": 10808, "protocol": "socks"}
		],
		"outbounds": [
			{"tag": "node-a", "protocol": "trojan", "settings": {"servers": [{"address": "a.example.com", "port": 443, "password": "pw"}]}},
			{"tag": "direct", "protocol": "freedom"}
		],
		"routing": {
			"rules": [
				{"type": "field", "domain": ["geosite:gfw"], "outboundTag": "node-a"}
			]
		}
	}`
	merged, _, _, err := PrepareMobileServerJSON(sample, true, RouteModeWhitelist, "node-a")
	if err != nil {
		t.Fatalf("PrepareMobileServerJSON: %v", err)
	}
	var doc map[string]any
	if err := json.Unmarshal([]byte(merged), &doc); err != nil {
		t.Fatalf("unmarshal merged: %v", err)
	}
	logCfg, _ := doc["log"].(map[string]any)
	if logCfg["access"] != nil || logCfg["error"] != nil {
		t.Fatalf("desktop log file paths were not stripped: %+v", logCfg)
	}
	if _, err := core.LoadConfig(core.FormatJSON, []byte(merged)); err != nil {
		t.Fatalf("core.LoadConfig failed (embedded geoip/geosite loader broken?): %v", err)
	}
}

func TestResolveActiveOutbound(t *testing.T) {
	nodes := []OutboundNode{
		{Tag: "node-a", Protocol: "trojan"},
		{Tag: "node-b", Protocol: "vless"},
	}
	if got := resolveActiveOutbound("", nodes); got != "node-a" {
		t.Fatalf("auto active outbound=%q want node-a", got)
	}
	if got := resolveActiveOutbound("node-b", nodes); got != "node-b" {
		t.Fatalf("selected active outbound=%q want node-b", got)
	}
	if got := resolveActiveOutbound("missing", nodes); got != "node-a" {
		t.Fatalf("missing fallback outbound=%q want node-a", got)
	}
	if got := resolveActiveOutbound("node-a", nil); got != "" {
		t.Fatalf("empty nodes outbound=%q want empty", got)
	}
}

func TestRunConnectivityCheckWithoutOwnerInstance(t *testing.T) {
	ctl := &controller{
		outbounds: []OutboundNode{{Tag: "node-a"}},
	}
	res := ctl.runConnectivityCheck(t.Context())
	if res.CNOk || res.ProxyOk {
		t.Fatalf("expected false results without owner instance: %+v", res)
	}
	if res.CNMs != -1 || res.ProxyMs != -1 {
		t.Fatalf("expected -1 ms without owner instance: %+v", res)
	}
	if res.ActiveOutbound != "node-a" {
		t.Fatalf("active_outbound=%q want node-a", res.ActiveOutbound)
	}
	if res.Error == "" {
		t.Fatalf("expected friendly error message when tunnel is not ready")
	}
}

func TestWaitConfigSignalsOnceWithoutDuplicateReconnect(t *testing.T) {
	ctl := &controller{
		waitConfig:    true,
		configReadyCh: make(chan struct{}, 1),
		reconnectCh:   make(chan struct{}, 1),
	}
	if !ctl.hasInitialConfig.CompareAndSwap(false, true) {
		t.Fatal("first CompareAndSwap should succeed")
	}
	select {
	case ctl.configReadyCh <- struct{}{}:
	default:
		t.Fatal("configReadyCh should accept initial signal")
	}
	if ctl.hasInitialConfig.CompareAndSwap(false, true) {
		t.Fatal("second CompareAndSwap should be false")
	}
	if len(ctl.reconnectCh) != 0 {
		t.Fatal("initial config signal must not also enqueue reconnectCh")
	}
}

func TestPrepareMobileServerJSONInjectsDNSHostsAndLoadConfig(t *testing.T) {
	singtun.SetFileDescriptorProvider(func() (int, error) { return 0, nil })
	t.Cleanup(func() { singtun.SetFileDescriptorProvider(nil) })

	const sample = `{
		"inbounds": [
			{"tag": "socks-in", "listen": "127.0.0.1", "port": 10808, "protocol": "socks"}
		],
		"outbounds": [
			{
				"tag": "node-a",
				"protocol": "trojan",
				"settings": {"servers": [{"address": "a.example.com", "port": 443, "password": "pw"}]},
				"streamSettings": {"network": "tcp", "sockopt": {"bindToDevice": "wlan0", "interface": "eth0", "mark": 255, "tproxy": "tproxy"}}
			},
			{"tag": "direct", "protocol": "freedom"}
		],
		"dns": {
			"hosts": {
				"dns.google": "8.8.4.4"
			}
		}
	}`
	preResolved := map[string][]string{
		"a.example.com": {"1.2.3.4", "2001:db8::1"},
		"dns.google":    {"1.1.1.1"},
	}
	merged, _, _, err := PrepareMobileServerJSONWithHosts(sample, true, RouteModeBlacklist, "node-a", preResolved)
	if err != nil {
		t.Fatalf("PrepareMobileServerJSONWithHosts: %v", err)
	}
	doc := parseDoc(t, merged)

	// bindToDevice must be stripped along with interface/mark/tproxy.
	outbounds := doc["outbounds"].([]any)
	nodeA := outbounds[0].(map[string]any)
	if stream, ok := nodeA["streamSettings"].(map[string]any); ok {
		if sockopt, ok := stream["sockopt"].(map[string]any); ok {
			if _, exists := sockopt["bindToDevice"]; exists {
				t.Fatalf("sockopt.bindToDevice was not stripped: %+v", sockopt)
			}
		}
	}

	hosts := doc["dns"].(map[string]any)["hosts"].(map[string]any)
	// User-defined key must win.
	if got := asString(hosts["dns.google"]); got != "8.8.4.4" {
		t.Fatalf("user dns.hosts[dns.google] overwritten: got %#v want 8.8.4.4", hosts["dns.google"])
	}
	// Default anti-deadlock & googleapis.cn hosts must be injected.
	if got := asString(hosts["domain:googleapis.cn"]); got != "googleapis.com" {
		t.Fatalf("domain:googleapis.cn=%#v want googleapis.com", hosts["domain:googleapis.cn"])
	}
	for _, k := range []string{"dot.pub", "doh.pub", "dns.alidns.com", "one.one.one.one", "dns.cloudflare.com", "cloudflare-dns.com", "dns.quad9.net"} {
		if _, ok := hosts[k]; !ok {
			t.Fatalf("missing default dns.hosts[%q]: %+v", k, hosts)
		}
	}
	// Pre-resolved host must be injected.
	ips, ok := hosts["a.example.com"].([]any)
	if !ok || len(ips) != 2 || asString(ips[0]) != "1.2.3.4" || asString(ips[1]) != "2001:db8::1" {
		t.Fatalf("unexpected pre-resolved host entry for a.example.com: %#v", hosts["a.example.com"])
	}

	if _, err := core.LoadConfig(core.FormatJSON, []byte(merged)); err != nil {
		t.Fatalf("core.LoadConfig rejected injected dns.hosts: %v\n%s", err, merged)
	}
}

func TestHandlePowerAndNetChange(t *testing.T) {
	ctl := &controller{
		conn:        rvstore.Connection{Mode: "remote"},
		powerCh:     make(chan struct{}, 1),
		reconnectCh: make(chan struct{}, 1),
	}
	ctl.screenOn.Store(true)

	// screen_on: false
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/power", strings.NewReader(`{"screen_on":false}`))
	ctl.handlePower(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("POST /power false status=%d body=%s", rec.Code, rec.Body.String())
	}
	if ctl.screenOn.Load() {
		t.Fatal("expected screenOn=false")
	}
	if len(ctl.powerCh) != 1 {
		t.Fatalf("expected powerCh signaled once, got len=%d", len(ctl.powerCh))
	}

	// Drain powerCh and toggle back to true.
	<-ctl.powerCh
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "/power", strings.NewReader(`{"screen_on":true}`))
	ctl.handlePower(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("POST /power true status=%d body=%s", rec.Code, rec.Body.String())
	}
	if !ctl.screenOn.Load() {
		t.Fatal("expected screenOn=true")
	}
	if len(ctl.powerCh) != 1 {
		t.Fatalf("expected powerCh signaled on wake, got len=%d", len(ctl.powerCh))
	}

	// Seed outbound DNS cache and verify /netchange flushes it and triggers reconnect.
	outboundDNSCache.mu.Lock()
	outboundDNSCache.entries["cached.example.com"] = cachedHostEntry{
		ips:       []string{"9.9.9.9"},
		expiresAt: time.Now().Add(time.Minute),
	}
	outboundDNSCache.mu.Unlock()

	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "/netchange", strings.NewReader(`{}`))
	ctl.handleNetChange(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("POST /netchange status=%d body=%s", rec.Code, rec.Body.String())
	}
	outboundDNSCache.mu.RLock()
	cacheLen := len(outboundDNSCache.entries)
	outboundDNSCache.mu.RUnlock()
	if cacheLen != 0 {
		t.Fatalf("expected outboundDNSCache flushed, got %d entries", cacheLen)
	}
	if len(ctl.reconnectCh) != 1 {
		t.Fatalf("expected reconnectCh signaled for remote mode, got len=%d", len(ctl.reconnectCh))
	}
}

func TestRefreshHeapMBCachedThrottlesWithin15Seconds(t *testing.T) {
	ctl := &controller{}
	t0 := time.Unix(1700000000, 0)
	_ = ctl.refreshHeapMBCached(t0)
	if got := ctl.lastMemReadNano.Load(); got != t0.UnixNano() {
		t.Fatalf("lastMemReadNano=%d want %d", got, t0.UnixNano())
	}

	// Within 15s: must not refresh timestamp or overwrite sentinel heap value.
	ctl.cachedHeapMB.Store(77)
	if got := ctl.refreshHeapMBCached(t0.Add(14 * time.Second)); got != 77 {
		t.Fatalf("within 15s got heap=%d want cached sentinel 77", got)
	}
	if got := ctl.lastMemReadNano.Load(); got != t0.UnixNano() {
		t.Fatalf("lastMemReadNano changed within 15s: got %d want %d", got, t0.UnixNano())
	}

	// At 15s: must refresh timestamp.
	t1 := t0.Add(15 * time.Second)
	_ = ctl.refreshHeapMBCached(t1)
	if got := ctl.lastMemReadNano.Load(); got != t1.UnixNano() {
		t.Fatalf("at 15s lastMemReadNano=%d want %d", got, t1.UnixNano())
	}
}

func TestPrepareMobileServerJSONLanShareAcrossModes(t *testing.T) {
	singtun.SetFileDescriptorProvider(func() (int, error) { return 9, nil })
	t.Cleanup(func() { singtun.SetFileDescriptorProvider(nil) })

	const base = `{
		"inbounds": [
			{"tag": "map-8080", "listen": "127.0.0.1", "port": 8080, "protocol": "dokodemo-door", "settings": {"address": "10.0.0.2", "port": 9000}}
		],
		"outbounds": [
			{"tag": "node-a", "protocol": "trojan", "settings": {"servers": [{"address": "a.example.com", "port": 443, "password": "pw"}]}},
			{"tag": "direct", "protocol": "freedom", "settings": {}}
		],
		"routing": {
			"rules": [
				{"type": "field", "domain": ["geosite:gfw"], "outboundTag": "node-a"}
			]
		}
	}`

	for _, mode := range []string{RouteModeWhitelist, RouteModeGlobal, RouteModeBlacklist} {
		t.Run(mode, func(t *testing.T) {
			merged, _, _, err := PrepareMobileServerJSONWithOptions(base, true, mode, "", MobileOptions{
				BlockQuic: true,
				LanShare:  true,
			})
			if err != nil {
				t.Fatalf("PrepareMobileServerJSONWithOptions(%s): %v", mode, err)
			}
			doc := parseDoc(t, merged)

			var gotSocks, gotHTTP map[string]any
			for _, entry := range doc["inbounds"].([]any) {
				in := entry.(map[string]any)
				switch asString(in["tag"]) {
				case LanSocksInboundTag:
					gotSocks = in
				case LanHTTPInboundTag:
					gotHTTP = in
				}
			}
			if gotSocks == nil {
				t.Fatalf("missing %s inbound", LanSocksInboundTag)
			}
			if asString(gotSocks["listen"]) != "0.0.0.0" || asInt(gotSocks["port"]) != LanSocksPort || asString(gotSocks["protocol"]) != "socks" {
				t.Fatalf("unexpected lan-socks-in: %+v", gotSocks)
			}
			socksSettings := gotSocks["settings"].(map[string]any)
			if asString(socksSettings["auth"]) != "noauth" || socksSettings["udp"] != true {
				t.Fatalf("unexpected lan-socks-in settings: %+v", socksSettings)
			}
			if sniff, _ := gotSocks["sniffing"].(map[string]any); sniff == nil || sniff["enabled"] != true || sniff["routeOnly"] != true {
				t.Fatalf("unexpected lan-socks-in sniffing: %+v", sniff)
			}

			if gotHTTP == nil {
				t.Fatalf("missing %s inbound", LanHTTPInboundTag)
			}
			if asString(gotHTTP["listen"]) != "0.0.0.0" || asInt(gotHTTP["port"]) != LanHTTPPort || asString(gotHTTP["protocol"]) != "http" {
				t.Fatalf("unexpected lan-http-in: %+v", gotHTTP)
			}
			if sniff, _ := gotHTTP["sniffing"].(map[string]any); sniff == nil || sniff["enabled"] != true || sniff["routeOnly"] != true {
				t.Fatalf("unexpected lan-http-in sniffing: %+v", sniff)
			}

			// Every rule targeting tun-in must also include lan-socks-in and lan-http-in.
			rules := doc["routing"].(map[string]any)["rules"].([]any)
			matchedTunRules := 0
			for _, entry := range rules {
				r := entry.(map[string]any)
				rawTags, exists := r["inboundTag"]
				if !exists || rawTags == nil {
					continue
				}
				if !ruleMatchesInboundTag(r, "tun-in") {
					continue
				}
				matchedTunRules++
				if !ruleMatchesInboundTag(r, LanSocksInboundTag) || !ruleMatchesInboundTag(r, LanHTTPInboundTag) {
					t.Fatalf("mode=%s rule missing LAN inbound tags: %+v", mode, r)
				}
			}
			if matchedTunRules == 0 {
				t.Fatalf("mode=%s expected at least one tun-in rule", mode)
			}

			if _, err := core.LoadConfig(core.FormatJSON, []byte(merged)); err != nil {
				t.Fatalf("mode=%s core.LoadConfig failed: %v", mode, err)
			}
		})
	}

	t.Run("replaces_existing_10808_10809_inbounds", func(t *testing.T) {
		const colliding = `{
			"inbounds": [
				{"tag": "legacy-socks", "listen": "127.0.0.1", "port": 10808, "protocol": "socks", "settings": {"auth": "noauth"}},
				{"tag": "legacy-http", "listen": "127.0.0.1", "port": 10809, "protocol": "http", "settings": {}}
			],
			"outbounds": [
				{"tag": "node-a", "protocol": "trojan", "settings": {"servers": [{"address": "a.example.com", "port": 443, "password": "pw"}]}},
				{"tag": "direct", "protocol": "freedom", "settings": {}}
			],
			"routing": {
				"rules": [
					{"type": "field", "inboundTag": ["legacy-socks"], "domain": ["geosite:gfw"], "outboundTag": "node-a"}
				]
			}
		}`
		merged, _, _, err := PrepareMobileServerJSONWithOptions(colliding, true, RouteModeBlacklist, "", MobileOptions{
			BlockQuic: true,
			LanShare:  true,
		})
		if err != nil {
			t.Fatalf("PrepareMobileServerJSONWithOptions(colliding): %v", err)
		}
		doc := parseDoc(t, merged)
		count10808, count10809 := 0, 0
		for _, entry := range doc["inbounds"].([]any) {
			in := entry.(map[string]any)
			switch asInt(in["port"]) {
			case LanSocksPort:
				count10808++
				if asString(in["tag"]) != LanSocksInboundTag || asString(in["listen"]) != "0.0.0.0" {
					t.Fatalf("expected replaced 10808 inbound, got %+v", in)
				}
			case LanHTTPPort:
				count10809++
				if asString(in["tag"]) != LanHTTPInboundTag || asString(in["listen"]) != "0.0.0.0" {
					t.Fatalf("expected replaced 10809 inbound, got %+v", in)
				}
			}
		}
		if count10808 != 1 || count10809 != 1 {
			t.Fatalf("expected exactly one 10808 and one 10809 inbound, got 10808=%d 10809=%d", count10808, count10809)
		}
		foundRewritten := false
		for _, entry := range doc["routing"].(map[string]any)["rules"].([]any) {
			r := entry.(map[string]any)
			if ruleMatchesInboundTag(r, "legacy-socks") {
				t.Fatalf("stale legacy-socks reference remained in rule: %+v", r)
			}
			if ruleMatchesInboundTag(r, LanSocksInboundTag) {
				foundRewritten = true
			}
		}
		if !foundRewritten {
			t.Fatal("expected legacy-socks rule rewritten to lan-socks-in")
		}
		if _, err := core.LoadConfig(core.FormatJSON, []byte(merged)); err != nil {
			t.Fatalf("colliding core.LoadConfig failed: %v", err)
		}
	})
}

func TestPrepareMobileServerJSONBlockQuicRules(t *testing.T) {
	singtun.SetFileDescriptorProvider(func() (int, error) { return 9, nil })
	t.Cleanup(func() { singtun.SetFileDescriptorProvider(nil) })

	// Whitelist with BlockQuic: true -> udp:443 -> blackhole comes AFTER private/CN direct rules.
	mergedWL, _, _, err := PrepareMobileServerJSONWithOptions(testMobileConfig, true, RouteModeWhitelist, "node-b", MobileOptions{BlockQuic: true})
	if err != nil {
		t.Fatal(err)
	}
	wlDoc := parseDoc(t, mergedWL)
	wlRules := wlDoc["routing"].(map[string]any)["rules"].([]any)
	idxPrivate, idxCNDomain, idxCNIP, idxBlockQuic, idxCatchAll := -1, -1, -1, -1, -1
	for i, entry := range wlRules {
		r := entry.(map[string]any)
		outTag := asString(r["outboundTag"])
		if outTag == "direct" && sliceContainsString(r["ip"], "geoip:private") {
			idxPrivate = i
		}
		if outTag == "direct" && sliceContainsString(r["domain"], "geosite:cn") {
			idxCNDomain = i
		}
		if outTag == "direct" && sliceContainsString(r["ip"], "geoip:cn") {
			idxCNIP = i
		}
		if (outTag == "blackhole" || outTag == "block") && asString(r["network"]) == "udp" && portRawString(r["port"]) == "443" {
			idxBlockQuic = i
		}
		if outTag == "node-b" && !hasNonEmpty(r["domain"]) && !hasNonEmpty(r["ip"]) && !hasNonEmpty(r["port"]) && !hasNonEmpty(r["network"]) {
			idxCatchAll = i
		}
	}
	if idxPrivate < 0 || idxCNDomain < 0 || idxCNIP < 0 || idxBlockQuic < 0 || idxCatchAll < 0 {
		t.Fatalf("whitelist missing expected rules: private=%d cnDom=%d cnIP=%d blockQuic=%d catchAll=%d rules=%+v",
			idxPrivate, idxCNDomain, idxCNIP, idxBlockQuic, idxCatchAll, wlRules)
	}
	if !(idxPrivate < idxBlockQuic && idxCNDomain < idxBlockQuic && idxCNIP < idxBlockQuic && idxBlockQuic < idxCatchAll) {
		t.Fatalf("whitelist rule ordering wrong: private=%d cnDom=%d cnIP=%d blockQuic=%d catchAll=%d",
			idxPrivate, idxCNDomain, idxCNIP, idxBlockQuic, idxCatchAll)
	}

	// Blacklist with BlockQuic: true -> both domain-scoped and FakeDNS-IP-scoped udp:443 -> blackhole rules exist (and no unconstrained rule).
	mergedBL, _, _, err := PrepareMobileServerJSONWithOptions(testMobileConfig, true, RouteModeBlacklist, "", MobileOptions{BlockQuic: true})
	if err != nil {
		t.Fatal(err)
	}
	blDoc := parseDoc(t, mergedBL)
	blRules := blDoc["routing"].(map[string]any)["rules"].([]any)
	foundScopedDomain := false
	foundScopedFakeIP := false
	for _, entry := range blRules {
		r := entry.(map[string]any)
		outTag := asString(r["outboundTag"])
		if (outTag == "blackhole" || outTag == "block") && asString(r["network"]) == "udp" && portRawString(r["port"]) == "443" {
			hasDomain := sliceContainsString(r["domain"], "geosite:gfw")
			hasFakeIP := sliceContainsString(r["ip"], "198.18.0.0/15")
			if !hasDomain && !hasFakeIP {
				t.Fatalf("blacklist udp:443 block rule must be scoped to proxy domains or FakeDNS IPs: %+v", r)
			}
			if hasDomain {
				foundScopedDomain = true
			}
			if hasFakeIP {
				foundScopedFakeIP = true
			}
		}
	}
	if !foundScopedDomain || !foundScopedFakeIP {
		t.Fatalf("blacklist missing scoped udp:443 block rules (domain=%v fakeIP=%v): %+v", foundScopedDomain, foundScopedFakeIP, blRules)
	}

	// BlockQuic: false -> no udp:443 -> blackhole/block rule in any mode.
	for _, mode := range []string{RouteModeWhitelist, RouteModeGlobal, RouteModeBlacklist} {
		mergedOff, _, _, err := PrepareMobileServerJSONWithOptions(testMobileConfig, true, mode, "", MobileOptions{BlockQuic: false})
		if err != nil {
			t.Fatal(err)
		}
		offDoc := parseDoc(t, mergedOff)
		for _, entry := range offDoc["routing"].(map[string]any)["rules"].([]any) {
			r := entry.(map[string]any)
			outTag := asString(r["outboundTag"])
			if (outTag == "blackhole" || outTag == "block") && asString(r["network"]) == "udp" && portRawString(r["port"]) == "443" {
				t.Fatalf("mode=%s BlockQuic=false must not contain udp:443 block rule: %+v", mode, r)
			}
		}
	}
}

func TestPrepareMobileServerJSONStrictCNDNSAntiPollution(t *testing.T) {
	singtun.SetFileDescriptorProvider(func() (int, error) { return 9, nil })
	t.Cleanup(func() { singtun.SetFileDescriptorProvider(nil) })

	const sample = `{
		"inbounds": [
			{"tag": "socks-in", "listen": "127.0.0.1", "port": 10808, "protocol": "socks"}
		],
		"outbounds": [
			{"tag": "node-a", "protocol": "trojan", "settings": {"servers": [{"address": "a.example.com", "port": 443, "password": "pw"}]}},
			{"tag": "direct", "protocol": "freedom", "settings": {}}
		],
		"routing": {
			"rules": [
				{"type": "field", "domain": ["geosite:gfw"], "outboundTag": "node-a"}
			]
		}
	}`
	merged, _, _, err := PrepareMobileServerJSONWithOptions(sample, true, RouteModeWhitelist, "node-a", MobileOptions{BlockQuic: true})
	if err != nil {
		t.Fatal(err)
	}
	doc := parseDoc(t, merged)
	servers := doc["dns"].(map[string]any)["servers"].([]any)
	if len(servers) < 2 {
		t.Fatalf("expected at least 2 dns servers, got %+v", servers)
	}
	first := servers[0].(map[string]any)
	if !sliceContainsString(first["domains"], "geosite:cn") {
		t.Fatalf("dns.servers[0] missing geosite:cn domain: %+v", first)
	}
	if !sliceContainsString(first["expectIPs"], "geoip:cn") {
		t.Fatalf("dns.servers[0] missing expectIPs geoip:cn: %+v", first)
	}
	if first["skipFallback"] != true {
		t.Fatalf("dns.servers[0] missing skipFallback=true: %+v", first)
	}
	foundOriginalCN := false
	for _, entry := range servers[1:] {
		srv := entry.(map[string]any)
		if asString(srv["tag"]) == "tun-dns-cn" {
			foundOriginalCN = true
			if asString(first["address"]) != asString(srv["address"]) {
				t.Fatalf("strict CN DNS address=%q want tun-dns-cn address=%q", first["address"], srv["address"])
			}
			if sliceContainsString(srv["domains"], "geosite:cn") {
				t.Fatalf("tun-dns-cn behind servers[0] must not duplicate geosite:cn: %+v", srv["domains"])
			}
			if !sliceContainsString(srv["domains"], "full:time.google.com") {
				t.Fatalf("tun-dns-cn must preserve explicit bypass domains: %+v", srv["domains"])
			}
			break
		}
	}
	if !foundOriginalCN {
		t.Fatalf("original tun-dns-cn entry missing behind dns.servers[0]: %+v", servers)
	}

	if _, err := core.LoadConfig(core.FormatJSON, []byte(merged)); err != nil {
		t.Fatalf("core.LoadConfig rejected strict CN DNS: %v", err)
	}
}

func TestGoogleStaticAndPKIDomainsResolveToFakeDNSAcrossModes(t *testing.T) {
	singtun.SetFileDescriptorProvider(func() (int, error) { return 0, nil })
	t.Cleanup(func() { singtun.SetFileDescriptorProvider(nil) })

	fakePool := netip.MustParsePrefix("198.18.0.0/15")
	targets := []string{
		"www.gstatic.com",
		"ssl.gstatic.com",
		"fonts.gstatic.com",
		"safebrowsing.googleapis.com",
		"o.pki.goog",
		"www.recaptcha.net",
		"www.google.com",
	}

	const sampleCfg = `{
		"inbounds": [
			{"tag": "socks-in", "listen": "127.0.0.1", "port": 10808, "protocol": "socks"}
		],
		"outbounds": [
			{"tag": "node-a", "protocol": "trojan", "settings": {"servers": [{"address": "a.example.com", "port": 443, "password": "pw"}]}},
			{"tag": "node-b", "protocol": "trojan", "settings": {"servers": [{"address": "b.example.com", "port": 443, "password": "pw"}]}},
			{"tag": "direct", "protocol": "freedom", "settings": {}}
		],
		"routing": {
			"domainStrategy": "IPIfNonMatch",
			"rules": [
				{"type": "field", "domain": ["geosite:gfw"], "outboundTag": "node-a"}
			]
		}
	}`

	for _, mode := range []string{RouteModeBlacklist, RouteModeWhitelist, RouteModeGlobal} {
		merged, _, _, err := PrepareMobileServerJSONWithOptions(sampleCfg, true, mode, "node-b", MobileOptions{BlockQuic: true})
		if err != nil {
			t.Fatalf("mode=%s prepare failed: %v", mode, err)
		}
		var doc map[string]any
		if err := json.Unmarshal([]byte(merged), &doc); err != nil {
			t.Fatalf("mode=%s unmarshal failed: %v", mode, err)
		}
		// Strip services.tun so inst.Start() can initialize DNS/FakeDNS without opening a host utun device.
		delete(doc, "services")
		stripped, err := json.Marshal(doc)
		if err != nil {
			t.Fatalf("mode=%s marshal failed: %v", mode, err)
		}
		v2Cfg, err := core.LoadConfig(core.FormatJSON, stripped)
		if err != nil {
			t.Fatalf("mode=%s LoadConfig failed: %v", mode, err)
		}
		inst, err := core.New(v2Cfg)
		if err != nil {
			t.Fatalf("mode=%s core.New failed: %v", mode, err)
		}
		if err := inst.Start(); err != nil {
			_ = inst.Close()
			t.Fatalf("mode=%s inst.Start failed: %v", mode, err)
		}

		clientRaw := inst.GetFeature(v2dns.ClientType())
		fakeClient, ok := clientRaw.(v2dns.ClientWithFakeDNS)
		if !ok || fakeClient == nil {
			_ = inst.Close()
			t.Fatalf("mode=%s dns client does not implement ClientWithFakeDNS", mode)
		}
		ip4Lookup := fakeClient.AsFakeDNSClient().(v2dns.IPv4Lookup)
		for _, host := range targets {
			ips, err := ip4Lookup.LookupIPv4(host)
			if err != nil || len(ips) == 0 {
				_ = inst.Close()
				t.Fatalf("mode=%s LookupIPv4(%s) failed: ips=%v err=%v", mode, host, ips, err)
			}
			addr, ok := netip.AddrFromSlice(ips[0])
			if !ok || !fakePool.Contains(addr.Unmap()) {
				_ = inst.Close()
				t.Fatalf("mode=%s %s resolved to %v, want FakeDNS IP in %s", mode, host, ips, fakePool)
			}
		}
		_ = inst.Close()
	}
}

func TestParseCloudflareTrace(t *testing.T) {
	body := "fl=123f456\nh=cp.cloudflare.com\nip=203.0.113.42\nts=1700000000.123\nvisit_scheme=http\nloc=JP\ncolo=NRT\n"
	ip, loc := parseCloudflareTrace(body)
	if ip != "203.0.113.42" || loc != "JP" {
		t.Fatalf("parseCloudflareTrace=%q,%q want 203.0.113.42,JP", ip, loc)
	}

	// Empty / malformed body should return empty strings.
	ip, loc = parseCloudflareTrace("garbage without equals\n")
	if ip != "" || loc != "" {
		t.Fatalf("expected empty result for malformed trace, got %q,%q", ip, loc)
	}
}

func TestHandleConfigDefaultsAndPartialUpdates(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("USERPROFILE", tmp)
	t.Setenv("HOME", tmp)

	store := rvstore.NewStore()
	ctl, err := newController(store, 0, "tok", newLogRing(16), func() {}, false)
	if err != nil {
		t.Fatalf("newController: %v", err)
	}
	if !ctl.prefs.BlockQuic || !ctl.prefs.AutoFailover || ctl.prefs.LanShare {
		t.Fatalf("unexpected default prefs: %+v", ctl.prefs)
	}

	// Simulate active failover and tunActive so status fields are exercised.
	ctl.stateMu.Lock()
	ctl.tunActive = true
	ctl.failoverOutbound = "node-b"
	ctl.outbounds = []OutboundNode{{Tag: "node-a"}, {Tag: "node-b"}}
	ctl.stateMu.Unlock()

	// Partial update changing only route_mode must preserve block_quic=true, auto_failover=true, lan_share=false, failover_outbound=node-b.
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/config", strings.NewReader(`{"mode":"local","route_mode":"whitelist"}`))
	ctl.handleConfig(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("POST /config status=%d body=%s", rec.Code, rec.Body.String())
	}
	st := ctl.snapshot()
	if !st.BlockQuic || !st.AutoFailover || st.LanShare || st.RouteMode != RouteModeWhitelist {
		t.Fatalf("partial update did not preserve defaults: %+v", st)
	}
	if st.FailoverOutbound != "node-b" || st.ActiveOutbound != "node-b" || st.SelectedOutbound != "" {
		t.Fatalf("expected failover_outbound=node-b in auto mode: %+v", st)
	}
	if st.LanSocksPort != 0 || st.LanHTTPPort != 0 {
		t.Fatalf("expected lan ports 0 when lan_share=false: %+v", st)
	}

	// Enable lan_share and disable block_quic, leaving auto_failover untouched.
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "/config", strings.NewReader(`{"lan_share":true,"block_quic":false}`))
	ctl.handleConfig(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("POST /config status=%d body=%s", rec.Code, rec.Body.String())
	}
	st = ctl.snapshot()
	if st.BlockQuic || !st.AutoFailover || !st.LanShare {
		t.Fatalf("unexpected prefs after update: %+v", st)
	}
	if st.LanSocksPort != LanSocksPort || st.LanHTTPPort != LanHTTPPort {
		t.Fatalf("expected lan ports %d/%d when lan_share=true and tunActive: %+v", LanSocksPort, LanHTTPPort, st)
	}

	// Disabling auto_failover must clear failover_outbound.
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "/config", strings.NewReader(`{"auto_failover":false}`))
	ctl.handleConfig(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("POST /config status=%d body=%s", rec.Code, rec.Body.String())
	}
	st = ctl.snapshot()
	if st.AutoFailover || st.FailoverOutbound != "" || st.ActiveOutbound != "node-a" {
		t.Fatalf("expected failover cleared when auto_failover=false: %+v", st)
	}

	// Reloading prefs from disk must preserve false/true values (no omitempty regression).
	loaded := loadMobilePrefs()
	if loaded.BlockQuic || loaded.AutoFailover || !loaded.LanShare || loaded.RouteMode != RouteModeWhitelist {
		t.Fatalf("persisted prefs mismatch: %+v", loaded)
	}

	// Manual non-empty selected_outbound must clear failover_outbound.
	ctl.stateMu.Lock()
	ctl.failoverOutbound = "node-b"
	ctl.stateMu.Unlock()
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "/config", strings.NewReader(`{"selected_outbound":"node-a"}`))
	ctl.handleConfig(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("POST /config status=%d body=%s", rec.Code, rec.Body.String())
	}
	st = ctl.snapshot()
	if st.SelectedOutbound != "node-a" || st.FailoverOutbound != "" || st.ActiveOutbound != "node-a" {
		t.Fatalf("expected manual selected_outbound to clear failover_outbound: %+v", st)
	}
}
