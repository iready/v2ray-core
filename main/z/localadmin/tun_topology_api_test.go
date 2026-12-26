package localadmin

import (
	"embed"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/v2fly/v2ray-core/v5/app/tun/singtun"
	pb "github.com/v2fly/v2ray-core/v5/main/z/proto"
	"github.com/v2fly/v2ray-core/v5/main/z/rocket"
)

func newTestTopologyHandler(t *testing.T, rawConfig string, tunUse bool) (*Handler, http.Handler) {
	t.Helper()
	home := t.TempDir()
	t.Setenv("USERPROFILE", home)
	t.Setenv("HOME", home)

	store := NewStore()
	if err := store.SaveTunProfile(TunProfile{
		Use:              tunUse,
		ExtraBypassHosts: []string{"internal.corp"},
	}); err != nil {
		t.Fatal(err)
	}
	if err := store.RVStore().SaveConfigCache(&pb.GetConfigRes{
		Version: 1,
		Config: []*pb.ConfigItem{
			{Key: "node-a", Config: rawConfig, Version: 1},
		},
	}, "tok"); err != nil {
		t.Fatal(err)
	}
	h := NewHandler(store, Hooks{
		GetConfig: func() AgentConfig {
			cfg := DefaultConfig()
			cfg.Active = "https://rocket.example.com"
			return cfg
		},
		GetRS: func() *rocket.RS { return nil },
	})
	return h, NewRouter(h, embed.FS{}, []byte("ok"))
}

func TestTunTopologyModes(t *testing.T) {
	blacklistCfg := `{
		"services": {"tun": {"tag": "tun-in", "name": "tun0"}},
		"outbounds": [
			{"tag": "proxy", "protocol": "vless", "settings": {"vnext": [{"address": "203.0.113.10", "port": 443}]}},
			{"tag": "direct", "protocol": "freedom"}
		],
		"routing": {
			"rules": [
				{"type": "field", "inboundTag": ["tun-in"], "domain": ["domain:openai.com"], "outboundTag": "proxy"},
				{"type": "field", "inboundTag": ["tun-in"], "domain": ["domain:cn.example.com"], "outboundTag": "direct"},
				{"type": "field", "inboundTag": ["tun-in"], "outboundTag": "direct"}
			]
		}
	}`
	_, r := newTestTopologyHandler(t, blacklistCfg, false)

	// Topology works in preview mode even when profile.Use == false.
	req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:19527/api/tun/topology", nil)
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("topology status=%d body=%s", w.Code, w.Body.String())
	}
	var topo TunTopology
	if err := json.Unmarshal(w.Body.Bytes(), &topo); err != nil {
		t.Fatal(err)
	}
	if topo.RoutingMode != "blacklist" || topo.PrimaryProxyOutbound != "proxy" || topo.OwnerKey != "node-a" {
		t.Fatalf("unexpected blacklist topo: %+v", topo)
	}
	if !topo.RulesSummary.BlockQUIC {
		t.Fatalf("expected BlockQUIC=true in merged policy: %+v", topo.RulesSummary)
	}

	// Whitelist mode check.
	whitelistCfg := `{
		"services": {"tun": {"tag": "tun-in", "name": "tun0"}},
		"outbounds": [
			{"tag": "proxy", "protocol": "vless", "settings": {"vnext": [{"address": "203.0.113.10", "port": 443}]}},
			{"tag": "direct", "protocol": "freedom"}
		],
		"routing": {
			"rules": [
				{"type": "field", "inboundTag": ["tun-in"], "outboundTag": "proxy"}
			]
		}
	}`
	_, wr := newTestTopologyHandler(t, whitelistCfg, true)
	req = httptest.NewRequest(http.MethodGet, "http://127.0.0.1:19527/api/tun/topology", nil)
	w = httptest.NewRecorder()
	wr.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("whitelist topology status=%d body=%s", w.Code, w.Body.String())
	}
	var wtopo TunTopology
	if err := json.Unmarshal(w.Body.Bytes(), &wtopo); err != nil {
		t.Fatal(err)
	}
	if wtopo.RoutingMode != "whitelist" || wtopo.CatchAllOutbound != "proxy" || !wtopo.DNS.RemoteViaProxy {
		t.Fatalf("unexpected whitelist topo: %+v", wtopo)
	}
	wantDefaultCIDR := singtun.DefaultTunIPv4 + "/30"
	if singtun.DefaultTunPrefix != 30 {
		t.Fatalf("unexpected DefaultTunPrefix=%d", singtun.DefaultTunPrefix)
	}
	if wtopo.TunIPv4 != wantDefaultCIDR {
		t.Fatalf("expected TunIPv4 with default prefix %q, got %q", wantDefaultCIDR, wtopo.TunIPv4)
	}
}

func TestTunTopologyPreservesOwnerWhenTunDisabledAndClassifiesLiveGeosite(t *testing.T) {
	home := t.TempDir()
	t.Setenv("USERPROFILE", home)
	t.Setenv("HOME", home)

	store := NewStore()
	if err := store.SaveTunProfile(TunProfile{Use: false}); err != nil {
		t.Fatal(err)
	}

	alphaNoTun := `{
		"outbounds": [{"tag": "direct", "protocol": "freedom"}]
	}`
	zetaWithTun := `{
		"services": {"tun": {"tag": "tun-in", "name": "tun0", "ips": [{"ip": [100, 127, 0, 1], "prefix": 16}]}},
		"outbounds": [{"tag": "direct", "protocol": "freedom"}]
	}`
	rs := &rocket.RS{
		Servers:        make(map[string]*rocket.ServerInstance),
		TunProfileFunc: func() TunProfile { return TunProfile{Use: false} },
	}
	rawRes := &pb.GetConfigRes{
		Version: 2,
		Config: []*pb.ConfigItem{
			{Key: "alpha-no-tun", Config: alphaNoTun, Version: 2},
			{Key: "zeta-with-tun", Config: zetaWithTun, Version: 2},
		},
	}
	if err := rs.RebuildConfig(rawRes); err != nil {
		t.Fatalf("RebuildConfig failed: %v", err)
	}
	t.Cleanup(rs.StopAllServers)

	h := NewHandler(store, Hooks{
		GetConfig: func() AgentConfig { return DefaultConfig() },
		GetRS:     func() *rocket.RS { return rs },
	})
	r := NewRouter(h, embed.FS{}, []byte("ok"))

	req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:19527/api/tun/topology", nil)
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("topology status=%d body=%s", w.Code, w.Body.String())
	}
	var topo TunTopology
	if err := json.Unmarshal(w.Body.Bytes(), &topo); err != nil {
		t.Fatal(err)
	}
	if topo.OwnerKey != "zeta-with-tun" {
		t.Fatalf("expected OwnerKey=zeta-with-tun from LatestConfig, got %q", topo.OwnerKey)
	}
	if topo.TunIPv4 != "100.127.0.1/16" {
		t.Fatalf("expected TunIPv4=100.127.0.1/16, got %q", topo.TunIPv4)
	}

	// Verify local-mode config source does not leak stale remote cache when rs == nil.
	if err := store.RVStore().SaveConfigCache(&pb.GetConfigRes{
		Version: 99,
		Config:  []*pb.ConfigItem{{Key: "stale-remote", Config: alphaNoTun, Version: 99}},
	}, "tok"); err != nil {
		t.Fatal(err)
	}
	lh := NewHandler(store, Hooks{
		GetConfig: func() AgentConfig {
			cfg := DefaultConfig()
			cfg.Mode = "local"
			cfg.LocalConfig = zetaWithTun
			return cfg
		},
		GetRS: func() *rocket.RS { return nil },
	})
	lr := NewRouter(lh, embed.FS{}, []byte("ok"))
	lw := httptest.NewRecorder()
	lr.ServeHTTP(lw, httptest.NewRequest(http.MethodGet, "http://127.0.0.1:19527/api/tun/topology", nil))
	var ltopo TunTopology
	if err := json.Unmarshal(lw.Body.Bytes(), &ltopo); err != nil {
		t.Fatal(err)
	}
	if ltopo.OwnerKey != "local" {
		t.Fatalf("expected local mode OwnerKey=local without leaking stale remote cache, got %q", ltopo.OwnerKey)
	}

	// Verify DNS tier resolution uses live_router result for geosite:* while keeping CN literal precedence.
	mergedDoc := map[string]any{
		"dns": map[string]any{
			"servers": []any{
				map[string]any{
					"tag":     "tun-dns-cn",
					"address": "tcp+local://223.5.5.5:53",
					"domains": []any{"geosite:cn", "full:time.google.com", "domain:time.google.com"},
				},
				map[string]any{
					"address": "fakedns",
					"domains": []any{"geosite:google", "geosite:gfw"},
				},
			},
		},
	}
	if tier, _ := classifyDomainDNSTier("www.google.com", mergedDoc, "proxy", "live_router"); tier != "fakedns" {
		t.Fatalf("expected www.google.com live proxy -> fakedns, got %q", tier)
	}
	if tier, _ := classifyDomainDNSTier("time.google.com", mergedDoc, "direct", "live_router"); tier != "cn_dns" {
		t.Fatalf("expected time.google.com literal cn_dns precedence, got %q", tier)
	}
	if tier, _ := classifyDomainDNSTier("www.baidu.com", mergedDoc, "direct", "live_router"); tier != "cn_dns" {
		t.Fatalf("expected www.baidu.com live direct -> cn_dns, got %q", tier)
	}

	// Verify CatchAllOutbound falls back to first outbound when no unconditional rule exists.
	noCatchAllDoc := map[string]any{
		"outbounds": []any{
			map[string]any{"tag": "direct", "protocol": "freedom"},
			map[string]any{"tag": "proxy", "protocol": "trojan"},
		},
		"routing": map[string]any{
			"rules": []any{
				map[string]any{"type": "field", "inboundTag": []any{"tun-in"}, "domain": []any{"geosite:gfw"}, "outboundTag": "proxy"},
			},
		},
	}
	fbTopo := summarizeTunTopology(tunTopologyCtx{
		doc:       noCatchAllDoc,
		tunTag:    "tun-in",
		outbounds: docOutboundProtocols(noCatchAllDoc),
	}, true, "Ethernet")
	if fbTopo.CatchAllOutbound != "direct" || fbTopo.RoutingMode != "blacklist" {
		t.Fatalf("expected fallback CatchAllOutbound=direct blacklist, got %+v", fbTopo)
	}
}
