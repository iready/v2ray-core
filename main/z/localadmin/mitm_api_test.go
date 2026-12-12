package localadmin

import (
	"embed"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/v2fly/v2ray-core/v5/main/z/mitmctl"
	"github.com/v2fly/v2ray-core/v5/main/z/rocket"
	"github.com/v2fly/v2ray-core/v5/main/z/rvstore"
)

func TestReportSecretRedactionAndMerge(t *testing.T) {
	red := redactReportConfig(rvstore.MitmReportConfig{
		Enabled: true,
		Secret:  "top-secret",
	})
	if red.Secret != "" || !red.HasSecret {
		t.Fatalf("secret should be redacted with HasSecret=true: %+v", red)
	}

	merged := mergeReportSecret(
		rvstore.MitmReportConfig{Enabled: true, HasSecret: true, Secret: ""},
		rvstore.MitmReportConfig{Secret: "top-secret"},
	)
	if merged.Secret != "top-secret" || merged.HasSecret {
		t.Fatalf("empty incoming secret must keep existing secret: %+v", merged)
	}
}

func TestMitmHTTPRoutesHARCurlBodyAndFilter(t *testing.T) {
	fs := mitmctl.Default().Flows()
	fs.Clear()
	defer fs.Clear()

	body := `{"needle":"hello"}`
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true,"keyword":"magic-resp"}`))
	}))
	defer srv.Close()

	d, err := mitmctl.Default().Replay(t.Context(), mitmctl.ReplayRequest{
		Method: "POST",
		URL:    srv.URL + "/echo",
		Body:   &body,
	})
	if err != nil {
		t.Fatalf("Replay failed: %v", err)
	}

	h := NewHandler(nil, Hooks{})
	var emptyFS embed.FS
	r := NewRouter(h, emptyFS, []byte("<html></html>"))

	// 1. HAR export route must NOT be shadowed by /api/mitm/flows/:id
	wHar := httptest.NewRecorder()
	reqHar := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:19527/api/mitm/flows/export.har", nil)
	reqHar.RemoteAddr = "127.0.0.1:12345"
	r.ServeHTTP(wHar, reqHar)
	if wHar.Code != http.StatusOK || !strings.Contains(wHar.Body.String(), `"version": "1.2"`) {
		t.Fatalf("HAR route failed: code=%d body=%s", wHar.Code, wHar.Body.String())
	}

	// 2. Query filter by body keyword
	wList := httptest.NewRecorder()
	reqList := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:19527/api/mitm/flows?q=magic-resp", nil)
	reqList.RemoteAddr = "127.0.0.1:12345"
	r.ServeHTTP(wList, reqList)
	if wList.Code != http.StatusOK {
		t.Fatalf("filter route failed: code=%d", wList.Code)
	}
	var listResp struct {
		Flows    []mitmctl.FlowSummary `json:"flows"`
		Filtered int                   `json:"filtered"`
	}
	if err := json.Unmarshal(wList.Body.Bytes(), &listResp); err != nil || listResp.Filtered != 1 {
		t.Fatalf("expected 1 filtered flow matching body keyword, got: %s", wList.Body.String())
	}

	// 3. cURL generation route
	wCurl := httptest.NewRecorder()
	reqCurl := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:19527/api/mitm/flows/"+d.ID+"/curl?shell=powershell", nil)
	reqCurl.RemoteAddr = "127.0.0.1:12345"
	r.ServeHTTP(wCurl, reqCurl)
	if wCurl.Code != http.StatusOK || !strings.Contains(wCurl.Body.String(), "curl.exe -X POST") {
		t.Fatalf("curl route failed: code=%d body=%s", wCurl.Code, wCurl.Body.String())
	}

	// 4. Raw body download route
	wBody := httptest.NewRecorder()
	reqBody := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:19527/api/mitm/flows/"+d.ID+"/body?side=resp&download=1", nil)
	reqBody.RemoteAddr = "127.0.0.1:12345"
	r.ServeHTTP(wBody, reqBody)
	if wBody.Code != http.StatusOK || !strings.Contains(wBody.Body.String(), "magic-resp") {
		t.Fatalf("body route failed: code=%d body=%s", wBody.Code, wBody.Body.String())
	}
}

func TestMitmCAPortalAndIgnoreHostRoutes(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("USERPROFILE", tmp)
	t.Setenv("HOME", tmp)

	h := NewHandler(NewStore(), Hooks{})
	var emptyFS embed.FS
	r := NewRouter(h, emptyFS, []byte("<html></html>"))

	// 1. CA info route
	wInfo := httptest.NewRecorder()
	reqInfo := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:19527/api/mitm/ca/info", nil)
	reqInfo.RemoteAddr = "127.0.0.1:12345"
	r.ServeHTTP(wInfo, reqInfo)
	if wInfo.Code != http.StatusOK {
		t.Fatalf("ca/info returned %d: %s", wInfo.Code, wInfo.Body.String())
	}
	var infoResp mitmCAInfoResp
	if err := json.Unmarshal(wInfo.Body.Bytes(), &infoResp); err != nil {
		t.Fatalf("unmarshal ca/info: %v", err)
	}
	if infoResp.Status == nil || len(infoResp.Status.AndroidHash) != 8 || !strings.Contains(infoResp.Guides.PowerShell, "mitmproxy-ca-cert.pem") {
		t.Fatalf("unexpected ca/info response: %+v", infoResp)
	}

	// 2. iOS mobileconfig & Android <hash>.0 routes
	wMC := httptest.NewRecorder()
	reqMC := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:19527/api/mitm/ca.mobileconfig", nil)
	reqMC.RemoteAddr = "127.0.0.1:12345"
	r.ServeHTTP(wMC, reqMC)
	if wMC.Code != http.StatusOK || !strings.Contains(wMC.Body.String(), "com.apple.security.root") {
		t.Fatalf("ca.mobileconfig failed: code=%d", wMC.Code)
	}

	wAnd := httptest.NewRecorder()
	reqAnd := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:19527/api/mitm/ca.android", nil)
	reqAnd.RemoteAddr = "127.0.0.1:12345"
	r.ServeHTTP(wAnd, reqAnd)
	if wAnd.Code != http.StatusOK || !strings.Contains(wAnd.Body.String(), "BEGIN CERTIFICATE") || strings.Contains(wAnd.Body.String(), "PRIVATE KEY") {
		t.Fatalf("ca.android failed or leaked private key: code=%d", wAnd.Code)
	}

	// 3. One-click ignore-host route (dedups host)
	for range 2 {
		wIgn := httptest.NewRecorder()
		reqIgn := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:19527/api/mitm/ignore-host", strings.NewReader(`{"host":"pinning.example.com:443"}`))
		reqIgn.RemoteAddr = "127.0.0.1:12345"
		reqIgn.Header.Set("Content-Type", "application/json")
		reqIgn.Header.Set("X-Rocket-CSRF", h.csrfToken)
		r.ServeHTTP(wIgn, reqIgn)
		if wIgn.Code != http.StatusOK {
			t.Fatalf("ignore-host failed: code=%d body=%s", wIgn.Code, wIgn.Body.String())
		}
	}
	saved, err := h.store.LoadMitmProfile()
	if err != nil {
		t.Fatalf("LoadMitmProfile: %v", err)
	}
	count := 0
	for _, host := range saved.IgnoreHosts {
		if host == "pinning.example.com" {
			count++
		}
	}
	if count != 1 {
		t.Fatalf("expected pinning.example.com saved once in IgnoreHosts, got %+v", saved.IgnoreHosts)
	}
	_ = mitmctl.Default().Stop()
}

func TestMitmProfileIncludesFreedomOutbounds(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("USERPROFILE", tmp)
	t.Setenv("HOME", tmp)

	rs := &rocket.RS{Servers: map[string]*rocket.ServerInstance{
		"alpha": {
			Key: "alpha",
			RawJSON: `{"outbounds":[` +
				`{"tag":"direct","protocol":"freedom"},` +
				`{"tag":"proxy","protocol":"vless","settings":{"vnext":[{"address":"1.2.3.4","port":443}]}},` +
				`{"tag":"dns-out","protocol":"dns"},` +
				`{"tag":"block","protocol":"blackhole"}` +
				`]}`,
		},
	}}
	h := NewHandler(NewStore(), Hooks{GetRS: func() *rocket.RS { return rs }})
	var emptyFS embed.FS
	r := NewRouter(h, emptyFS, []byte("<html></html>"))

	w := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:19527/api/mitm/profile", nil)
	req.RemoteAddr = "127.0.0.1:12345"
	r.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("mitm/profile returned %d: %s", w.Code, w.Body.String())
	}
	var resp MitmProfileResponse
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatalf("unmarshal profile: %v", err)
	}
	tags := map[string]string{}
	for _, ob := range resp.AvailableOutbounds {
		tags[ob.Tag] = ob.Protocol
	}
	if tags["direct"] != "freedom" || tags["proxy"] != "vless" {
		t.Fatalf("expected direct(freedom) and proxy(vless) in available_outbounds, got %+v", resp.AvailableOutbounds)
	}
	if _, hasDNS := tags["dns-out"]; hasDNS {
		t.Fatalf("dns outbound must not be listed in available_outbounds: %+v", resp.AvailableOutbounds)
	}
	if _, hasBlock := tags["block"]; hasBlock {
		t.Fatalf("blackhole outbound must not be listed in available_outbounds: %+v", resp.AvailableOutbounds)
	}
}
