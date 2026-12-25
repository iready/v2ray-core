package localadmin

import (
	"bytes"
	"embed"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"reflect"
	"testing"

	pb "github.com/v2fly/v2ray-core/v5/main/z/proto"
	"github.com/v2fly/v2ray-core/v5/main/z/rocket"
)

func nodeTones(nodes []FlowTraceNode) []string {
	out := make([]string, 0, len(nodes))
	for _, n := range nodes {
		out = append(out, n.Tone)
	}
	return out
}

func postFlowTrace(t *testing.T, r http.Handler, h *Handler, body string) (int, FlowTraceResponse) {
	t.Helper()
	rq := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:19527/api/flow/trace", bytes.NewBufferString(body))
	rq.Header.Set("Content-Type", "application/json")
	rq.Header.Set("X-Rocket-CSRF", h.csrfToken)
	rw := httptest.NewRecorder()
	r.ServeHTTP(rw, rq)
	var resp FlowTraceResponse
	if rw.Code == http.StatusOK {
		if err := json.Unmarshal(rw.Body.Bytes(), &resp); err != nil {
			t.Fatalf("unmarshal FlowTraceResponse failed: %v body=%s", err, rw.Body.String())
		}
	}
	return rw.Code, resp
}

func TestFlowEntrypointsAndMultiScenarioTrace(t *testing.T) {
	rawCfg := `{
		"services": {"tun": {"tag": "tun-in", "name": "tun0"}},
		"inbounds": [
			{
				"tag": "socks-in",
				"protocol": "socks",
				"listen": "127.0.0.1",
				"port": 10808,
				"settings": {"udp": true}
			},
			{
				"tag": "mysql_in",
				"protocol": "dokodemo-door",
				"listen": "127.0.0.1",
				"port": 13306,
				"settings": {
					"address": "10.0.0.12",
					"port": 3306,
					"network": "tcp",
					"followRedirect": false
				}
			},
			{
				"tag": "tun-dns-in",
				"protocol": "dokodemo-door",
				"listen": "127.0.0.1",
				"port": 10053,
				"settings": {"address": "223.5.5.5", "port": 53, "network": "tcp,udp"}
			}
		],
		"reverse": {
			"bridges": [
				{"tag": "bridge_a", "domain": "internal.example"}
			]
		},
		"outbounds": [
			{"tag": "kj_out", "protocol": "vless", "settings": {"vnext": [{"address": "203.0.113.10", "port": 443}]}},
			{"tag": "direct", "protocol": "freedom"},
			{"tag": "to_socket_in", "protocol": "loopback", "settings": {"inboundTag": "socket_in"}}
		],
		"routing": {
			"rules": [
				{"type": "field", "inboundTag": ["mysql_in"], "outboundTag": "to_socket_in"},
				{"type": "field", "inboundTag": ["socket_in"], "port": "3306", "outboundTag": "kj_out"},
				{"type": "field", "inboundTag": ["tun-in"], "domain": ["domain:openai.com"], "outboundTag": "kj_out"},
				{"type": "field", "inboundTag": ["tun-in"], "domain": ["domain:cn.example.com"], "outboundTag": "direct"}
			]
		}
	}`
	h, r := newTestTopologyHandler(t, rawCfg, false)

	// 1. GET /api/flow/entrypoints (preview TUN, fixed dokodemo-door, reverse-bridge, internal tun-dns-in).
	w := httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "http://127.0.0.1:19527/api/flow/entrypoints", nil))
	if w.Code != http.StatusOK {
		t.Fatalf("entrypoints status=%d body=%s", w.Code, w.Body.String())
	}
	var epResp struct {
		Items []FlowEntrypoint `json:"items"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &epResp); err != nil {
		t.Fatal(err)
	}
	byTag := make(map[string]FlowEntrypoint, len(epResp.Items))
	for _, it := range epResp.Items {
		byTag[it.Tag] = it
	}
	tunEP, ok := byTag["tun-in"]
	if !ok || tunEP.Kind != "tun" || !tunEP.IsTunOwner || !tunEP.Preview || tunEP.ID != "node-a\x00tun-in" {
		t.Fatalf("unexpected tun entrypoint: %+v (ok=%v)", tunEP, ok)
	}
	mysqlEP, ok := byTag["mysql_in"]
	if !ok || mysqlEP.Kind != "mapping" || mysqlEP.FixedTarget != "10.0.0.12:3306" || mysqlEP.DefaultNetwork != "tcp" {
		t.Fatalf("unexpected mysql entrypoint: %+v (ok=%v)", mysqlEP, ok)
	}
	brEP, ok := byTag["bridge_a"]
	if !ok || brEP.Kind != "reverse" || brEP.Protocol != "reverse-bridge" || brEP.Listen != "internal.example" {
		t.Fatalf("unexpected reverse entrypoint: %+v (ok=%v)", brEP, ok)
	}
	dnsEP, ok := byTag["tun-dns-in"]
	if !ok || dnsEP.Kind != "internal" {
		t.Fatalf("unexpected internal dns entrypoint: %+v (ok=%v)", dnsEP, ok)
	}

	// Deterministic order: tun, proxy, mapping, reverse, internal.
	if epResp.Items[0].Tag != "tun-in" || epResp.Items[1].Tag != "socks-in" || epResp.Items[2].Tag != "mysql_in" || epResp.Items[3].Tag != "bridge_a" {
		t.Fatalf("unexpected entrypoint sort order: %+v", epResp.Items)
	}

	// 2. tun-in bypass LAN & FakeDNS proxy.
	code, bypassResp := postFlowTrace(t, r, h, `{"server_key":"node-a","inbound_tag":"tun-in","target":"192.168.1.20"}`)
	if code != 200 || bypassResp.FinalKind != "bypass" || bypassResp.Source != "bypass_plan" {
		t.Fatalf("lan bypass: code=%d resp=%+v", code, bypassResp)
	}
	if !reflect.DeepEqual(nodeTones(bypassResp.Nodes), []string{"inbound", "bypass", "egress"}) {
		t.Fatalf("lan bypass tones=%v", nodeTones(bypassResp.Nodes))
	}

	code, proxyResp := postFlowTrace(t, r, h, `{"server_key":"node-a","inbound_tag":"tun-in","target":"https://api.openai.com/v1"}`)
	if code != 200 || proxyResp.FinalKind != "proxy" || proxyResp.FinalOutbound != "kj_out" || proxyResp.Source != "static_rules" {
		t.Fatalf("fakedns proxy: code=%d resp=%+v", code, proxyResp)
	}
	if !reflect.DeepEqual(nodeTones(proxyResp.Nodes), []string{"inbound", "dns", "route", "proxy", "egress"}) {
		t.Fatalf("fakedns proxy tones=%v", nodeTones(proxyResp.Nodes))
	}

	// 3. Fixed dokodemo-door rewrite + multi-hop loopback.
	code, loopResp := postFlowTrace(t, r, h, `{"server_key":"node-a","inbound_tag":"mysql_in"}`)
	if code != 200 || loopResp.FinalKind != "proxy" || loopResp.FinalOutbound != "kj_out" || loopResp.EffectiveHost != "10.0.0.12" || loopResp.EffectivePort != 3306 {
		t.Fatalf("loopback trace: code=%d resp=%+v", code, loopResp)
	}
	wantTones := []string{"inbound", "rewrite", "route", "loopback", "route", "proxy", "egress"}
	if !reflect.DeepEqual(nodeTones(loopResp.Nodes), wantTones) {
		t.Fatalf("loopback tones=%v want %v", nodeTones(loopResp.Nodes), wantTones)
	}
	var hop1Rule, hop2Rule *FlowEvaluatedRule
	for i := range loopResp.Rules {
		ev := &loopResp.Rules[i]
		if ev.Matched && ev.Hop == 1 {
			hop1Rule = ev
		} else if ev.Matched && ev.Hop == 2 {
			hop2Rule = ev
		}
	}
	if hop1Rule == nil || hop1Rule.InboundFilter != "mysql_in" || hop1Rule.OutboundTag != "to_socket_in" {
		t.Fatalf("unexpected hop1 matched rule: %+v (all=%+v)", hop1Rule, loopResp.Rules)
	}
	if hop2Rule == nil || hop2Rule.InboundFilter != "socket_in" || hop2Rule.OutboundTag != "kj_out" {
		t.Fatalf("unexpected hop2 matched rule: %+v (all=%+v)", hop2Rule, loopResp.Rules)
	}
	if loopResp.Nodes[2].Title != fmt.Sprintf("规则 #%d", hop1Rule.Index) ||
		loopResp.Nodes[3].Title != "to_socket_in → socket_in" ||
		loopResp.Nodes[4].Title != fmt.Sprintf("规则 #%d", hop2Rule.Index) {
		t.Fatalf("unexpected loopback node titles: %+v", loopResp.Nodes)
	}

	// 4. Unmatched rule falls back to outbounds[0] (kj_out).
	code, fallbackResp := postFlowTrace(t, r, h, `{"server_key":"node-a","inbound_tag":"socks-in","target":"unmatched.example"}`)
	if code != 200 || fallbackResp.FinalKind != "proxy" || fallbackResp.FinalOutbound != "kj_out" {
		t.Fatalf("fallback trace: code=%d resp=%+v", code, fallbackResp)
	}
	if fallbackResp.Nodes[2].Stage != "默认兜底" || fallbackResp.Nodes[2].Title != "首出站默认路由" {
		t.Fatalf("expected fallback route node, got %+v", fallbackResp.Nodes[2])
	}

	// Non-fixed inbound requires non-empty target -> 400.
	if code, _ := postFlowTrace(t, r, h, `{"server_key":"node-a","inbound_tag":"socks-in","target":""}`); code != http.StatusBadRequest {
		t.Fatalf("empty target on socks-in status=%d want 400", code)
	}
	// Missing server_key -> 404.
	if code, _ := postFlowTrace(t, r, h, `{"server_key":"missing","inbound_tag":"socks-in","target":"example.com"}`); code != http.StatusNotFound {
		t.Fatalf("missing server_key status=%d want 404", code)
	}
}

func TestFlowTraceUsesLiveRouter(t *testing.T) {
	home := t.TempDir()
	t.Setenv("USERPROFILE", home)
	t.Setenv("HOME", home)

	store := NewStore()
	if err := store.SaveTunProfile(TunProfile{Use: false}); err != nil {
		t.Fatal(err)
	}

	liveCfg := `{
		"inbounds": [
			{"tag": "socks-live", "protocol": "socks", "listen": "127.0.0.1", "port": 0, "settings": {"udp": true}}
		],
		"outbounds": [
			{"tag": "direct", "protocol": "freedom"},
			{"tag": "proxy-live", "protocol": "freedom"}
		],
		"routing": {
			"rules": [
				{"type": "field", "inboundTag": ["socks-live"], "domain": ["domain:alpha.example"], "outboundTag": "direct"},
				{"type": "field", "inboundTag": ["socks-live"], "domain": ["domain:beta.example"], "outboundTag": "proxy-live"}
			]
		}
	}`
	rs := &rocket.RS{
		Servers:        make(map[string]*rocket.ServerInstance),
		TunProfileFunc: func() TunProfile { return TunProfile{Use: false} },
	}
	if err := rs.RebuildConfig(&pb.GetConfigRes{
		Version: 1,
		Config:  []*pb.ConfigItem{{Key: "live-node", Config: liveCfg, Version: 1}},
	}); err != nil {
		t.Fatalf("RebuildConfig failed: %v", err)
	}
	t.Cleanup(rs.StopAllServers)

	h := NewHandler(store, Hooks{
		GetConfig: func() AgentConfig { return DefaultConfig() },
		GetRS:     func() *rocket.RS { return rs },
	})
	r := NewRouter(h, embed.FS{}, []byte("ok"))

	code, resp := postFlowTrace(t, r, h, `{"server_key":"live-node","inbound_tag":"socks-live","target":"sub.beta.example:443"}`)
	if code != http.StatusOK {
		t.Fatalf("live trace status=%d", code)
	}
	if resp.Source != "live_router" {
		t.Fatalf("got source=%q, want live_router", resp.Source)
	}
	if resp.FinalOutbound != "proxy-live" {
		t.Fatalf("got final_outbound=%q, want proxy-live", resp.FinalOutbound)
	}
	var matchedIdx int
	for _, ev := range resp.Rules {
		if ev.Matched {
			matchedIdx = ev.Index
		}
	}
	if matchedIdx != 2 {
		t.Fatalf("got matched rule index=%d, want 2 (rules=%+v)", matchedIdx, resp.Rules)
	}
}
