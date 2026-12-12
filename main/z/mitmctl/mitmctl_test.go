package mitmctl

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/andybalholm/brotli"
	"github.com/google/uuid"
	"github.com/klauspost/compress/zstd"
	"github.com/v2fly/v2ray-core/v5/main/z/rvstore"
	"golang.org/x/text/encoding/simplifiedchinese"
)

func TestDecodeZstdBrotliGzipAndGB18030(t *testing.T) {
	// zstd
	var zb bytes.Buffer
	zw, err := zstd.NewWriter(&zb)
	if err != nil {
		t.Fatalf("zstd writer: %v", err)
	}
	_, _ = zw.Write([]byte(`{"hello":"zstd"}`))
	_ = zw.Close()
	if got := string(decodeContentEncoding("zstd", zb.Bytes())); got != `{"hello":"zstd"}` {
		t.Fatalf("zstd decode failed: %q", got)
	}
	// magic-byte zstd without header
	if got := string(decodeContentEncoding("", zb.Bytes())); got != `{"hello":"zstd"}` {
		t.Fatalf("zstd magic decode failed: %q", got)
	}

	// brotli
	var bb bytes.Buffer
	bw := brotli.NewWriter(&bb)
	_, _ = bw.Write([]byte("hello brotli"))
	_ = bw.Close()
	if got := string(decodeContentEncoding("br", bb.Bytes())); got != "hello brotli" {
		t.Fatalf("brotli decode failed: %q", got)
	}

	// gzip
	var gb bytes.Buffer
	gw := gzip.NewWriter(&gb)
	_, _ = gw.Write([]byte("hello gzip"))
	_ = gw.Close()
	if got := string(decodeContentEncoding("gzip", gb.Bytes())); got != "hello gzip" {
		t.Fatalf("gzip decode failed: %q", got)
	}

	// GB18030 without explicit charset
	gbBytes, err := simplifiedchinese.GB18030.NewEncoder().Bytes([]byte("商品订单查询成功：可近"))
	if err != nil {
		t.Fatalf("gb18030 encode: %v", err)
	}
	txt, cs, isBin, _ := decodeBodyText("application/json", gbBytes, 4096)
	if isBin || cs != "gb18030" || txt != "商品订单查询成功：可近" {
		t.Fatalf("gb18030 decode failed: txt=%q cs=%q bin=%v", txt, cs, isBin)
	}

	// binary content-type
	txt, cs, isBin, _ = decodeBodyText("image/png", []byte{0x89, 0x50, 0x4e, 0x47}, 4096)
	if !isBin || cs != "binary" || !strings.HasPrefix(txt, "[binary hex] 89 50 4e 47") {
		t.Fatalf("binary preview failed: txt=%q cs=%q bin=%v", txt, cs, isBin)
	}
}

func TestFlowStoreFilterCurlAndHAR(t *testing.T) {
	fs := NewFlowStore(10)
	fs.RecordExternal(&storedFlow{
		sum: FlowSummary{
			ID:           "f1",
			Method:       "POST",
			URL:          "https://api.example.com/v1/orders?id=1",
			Host:         "api.example.com",
			Protocol:     "https",
			ContentType:  "application/json",
			StatusCode:   200,
			ReqSize:      13,
			RespSize:     11,
			DurationMs:   45,
			StartedAt:    time.Now().UTC().Format(time.RFC3339Nano),
			MatchedRules: []string{"mock:order"},
		},
		reqHdr:          map[string][]string{"Content-Type": {"application/json"}, "X-Token": {"a'b"}},
		respHdr:         map[string][]string{"Content-Type": {"application/json"}},
		reqBody:         []byte(`{"order":123}`),
		respBody:        []byte(`{"ok":true}`),
		reqContentType:  "application/json",
		respContentType: "application/json",
		respEncoding:    "zstd",
	})
	fs.RecordExternal(&storedFlow{
		sum: FlowSummary{
			ID:         "f2",
			Method:     "GET",
			URL:        "https://cdn.example.com/app.js",
			Host:       "cdn.example.com",
			Protocol:   "https",
			StatusCode: 404,
			DurationMs: 5,
			StartedAt:  time.Now().UTC().Format(time.RFC3339Nano),
		},
	})

	rows, total, filtered := fs.Filter(FlowFilter{Status: "4xx"})
	if total != 2 || filtered != 1 || len(rows) != 1 || rows[0].ID != "f2" {
		t.Fatalf("4xx filter mismatch: rows=%+v total=%d filtered=%d", rows, total, filtered)
	}

	rows, _, filtered = fs.Filter(FlowFilter{OnlyMatched: true, Q: "123"})
	if filtered != 1 || len(rows) != 1 || rows[0].ID != "f1" {
		t.Fatalf("onlyMatched+q filter mismatch: rows=%+v", rows)
	}

	detail, ok := fs.GetWithOptions("f1", true)
	if !ok {
		t.Fatal("flow f1 not found")
	}
	rawReq, _, ok := fs.RawBody("f1", "req")
	if !ok {
		t.Fatal("raw req not found")
	}
	bashCurl := BuildCurl(detail, rawReq, "bash")
	if !strings.Contains(bashCurl, `curl -X POST 'https://api.example.com/v1/orders?id=1'`) ||
		!strings.Contains(bashCurl, `--compressed`) ||
		!strings.Contains(bashCurl, `'X-Token: a'\''b'`) {
		t.Fatalf("unexpected bash curl: %s", bashCurl)
	}
	psCurl := BuildCurl(detail, rawReq, "powershell")
	if !strings.Contains(psCurl, `curl.exe -X POST`) || !strings.Contains(psCurl, `'X-Token: a''b'`) {
		t.Fatalf("unexpected powershell curl: %s", psCurl)
	}

	harBytes, err := BuildHAR(fs.Snapshots(FlowFilter{}))
	if err != nil {
		t.Fatalf("BuildHAR error: %v", err)
	}
	var parsed map[string]any
	if err := json.Unmarshal(harBytes, &parsed); err != nil {
		t.Fatalf("invalid HAR json: %v", err)
	}
	logObj := parsed["log"].(map[string]any)
	if logObj["version"] != "1.2" || len(logObj["entries"].([]any)) != 2 {
		t.Fatalf("unexpected HAR log: %+v", logObj)
	}
}

func TestShouldInterceptHostDualMode(t *testing.T) {
	excludeProf := rvstore.MitmProfile{
		SSLMode:     "exclude",
		IgnoreHosts: []string{"localhost", "*.wechat.com"},
	}
	if ShouldInterceptHost("localhost:8080", excludeProf) {
		t.Fatal("exclude mode should ignore localhost")
	}
	if ShouldInterceptHost("pay.wechat.com:443", excludeProf) {
		t.Fatal("exclude mode should match *.wechat.com")
	}
	if !ShouldInterceptHost("api.example.com:443", excludeProf) {
		t.Fatal("exclude mode should intercept non-ignored host")
	}

	includeProf := rvstore.MitmProfile{
		SSLMode:      "include",
		IncludeHosts: []string{"*.example.com", "shop.test"},
		IgnoreHosts:  []string{"blocked.example.com"},
	}
	if !ShouldInterceptHost("api.example.com:443", includeProf) {
		t.Fatal("include mode should intercept *.example.com")
	}
	if ShouldInterceptHost("blocked.example.com:443", includeProf) {
		t.Fatal("ignore list must still override include list")
	}
	for _, appleHost := range []string{"p123-caldav.icloud.com:443", "gateway.icloud.com.cn:443", "gspe1-ssl.ls.apple.com:443"} {
		if ShouldInterceptHost(appleHost, excludeProf) {
			t.Fatalf("expected Apple/iCloud host %q to always bypass MITM", appleHost)
		}
	}
	if ShouldInterceptHost("google.com:443", includeProf) {
		t.Fatal("include mode must not intercept unlisted host")
	}
}

func TestRewriteAddonActions(t *testing.T) {
	fs := NewFlowStore(20)
	shortCutCount := 0
	rules := []rvstore.MitmRewriteRule{
		{
			ID:          "r-block",
			Enabled:     true,
			Note:        "deny-ads",
			Host:        "ads.example.com",
			Action:      "block",
			StatusCode:  451,
			ReplaceBody: "blocked!",
		},
		{
			ID:          "r-mock",
			Enabled:     true,
			Note:        "mock-user",
			Method:      "GET",
			Host:        "api.example.com",
			Path:        "/v1/user*",
			Action:      "mock",
			StatusCode:  201,
			SetHeaders:  map[string]string{"X-Env": "mock"},
			ReplaceBody: `{"user":"zyq"}`,
		},
		{
			ID:            "r-mod-resp",
			Enabled:       true,
			Note:          "patch-resp",
			Host:          "api.example.com",
			Path:          "/v1/orders",
			Action:        "modify_response",
			SetHeaders:    map[string]string{"X-Patched": "yes"},
			RemoveHeaders: []string{"X-Secret"},
			FindText:      `"status":"old"`,
			ReplaceText:   `"status":"new"`,
		},
	}
	addon := NewRewriteAddon(rules, fs, func(f *Flow) {
		shortCutCount++
		NewRecorderAddon(fs).Response(f)
	})

	// Block
	u1, _ := url.Parse("https://ads.example.com/pixel")
	f1 := &Flow{ID: uuid.NewString(), Request: &FlowRequest{Method: "GET", URL: u1, Header: http.Header{}}, StartTime: time.Now()}
	addon.Requestheaders(f1)
	if f1.Response == nil || f1.Response.StatusCode != 451 || string(f1.Response.Body) != "blocked!" {
		t.Fatalf("block failed: %+v", f1.Response)
	}

	// Mock
	u2, _ := url.Parse("https://api.example.com/v1/user/profile")
	f2 := &Flow{ID: uuid.NewString(), Request: &FlowRequest{Method: "GET", URL: u2, Header: http.Header{}}, StartTime: time.Now()}
	addon.Requestheaders(f2)
	if f2.Response == nil || f2.Response.StatusCode != 201 || f2.Response.Header.Get("X-Env") != "mock" || shortCutCount != 2 {
		t.Fatalf("mock failed: %+v shortCut=%d", f2.Response, shortCutCount)
	}

	// Modify gzipped response
	var gz bytes.Buffer
	gw := gzip.NewWriter(&gz)
	_, _ = gw.Write([]byte(`{"status":"old","id":1}`))
	_ = gw.Close()
	u3, _ := url.Parse("https://api.example.com/v1/orders")
	f3 := &Flow{
		ID:      uuid.NewString(),
		Request: &FlowRequest{Method: "POST", URL: u3, Header: http.Header{}},
		Response: &FlowResponse{
			StatusCode: 200,
			Header:     http.Header{"Content-Encoding": {"gzip"}, "X-Secret": {"dropme"}},
			Body:       gz.Bytes(),
		},
		StartTime: time.Now(),
	}
	addon.Response(f3)
	if f3.Response.Header.Get("X-Patched") != "yes" || f3.Response.Header.Get("X-Secret") != "" {
		t.Fatalf("header rewrite failed: %+v", f3.Response.Header)
	}
	if f3.Response.Header.Get("Content-Encoding") != "" || string(f3.Response.Body) != `{"status":"new","id":1}` {
		t.Fatalf("body rewrite failed: %q", string(f3.Response.Body))
	}
}

func TestReportAddonAndReplayAndTerminalEnv(t *testing.T) {
	// Report server test
	var mu sync.Mutex
	var received []map[string]any
	var gotTag, gotSecret string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		gotTag = r.Header.Get("X-Rocket-Reporter-Tag")
		gotSecret = r.Header.Get("X-Rocket-Reporter-Secret")
		var payload map[string]any
		_ = json.NewDecoder(r.Body).Decode(&payload)
		received = append(received, payload)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"echo":"ok"}`))
	}))
	defer srv.Close()

	fs := NewFlowStore(10)
	reporter := NewReportAddon(rvstore.MitmReportConfig{
		Enabled:     true,
		Endpoint:    srv.URL + "/ingest",
		Tag:         "qa-tag",
		Secret:      "top-secret",
		Hosts:       []string{"api.example.com"},
		IncludeBody: true,
	}, fs)

	uAPI, _ := url.Parse("https://api.example.com/ping")
	reporter.Response(&Flow{
		ID:        uuid.NewString(),
		Request:   &FlowRequest{Method: "GET", URL: uAPI, Header: http.Header{}},
		Response:  &FlowResponse{StatusCode: 200, Header: http.Header{"Content-Type": {"application/json"}}, Body: []byte(`{"pong":1}`)},
		StartTime: time.Now(),
	})
	// Self-loop host must be skipped
	uSelf, _ := url.Parse(srv.URL + "/ingest")
	reporter.Response(&Flow{
		ID:       uuid.NewString(),
		Request:  &FlowRequest{Method: "POST", URL: uSelf, Header: http.Header{}},
		Response: &FlowResponse{StatusCode: 200, Header: http.Header{}, Body: []byte("ok")},
	})

	_ = reporter.Close()
	stats := reporter.Stats()
	if stats.Sent != 1 || stats.Failed != 0 {
		t.Fatalf("unexpected report stats: %+v", stats)
	}
	if gotTag != "qa-tag" || gotSecret != "top-secret" || len(received) != 1 || received[0]["resp_body"] != `{"pong":1}` {
		t.Fatalf("unexpected reported payload: tag=%q secret=%q received=%+v", gotTag, gotSecret, received)
	}

	// Replay test
	mgr := &Manager{flows: NewFlowStore(10)}
	body := `{"check":true}`
	detail, err := mgr.Replay(context.Background(), ReplayRequest{
		Method:  "POST",
		URL:     srv.URL + "/echo",
		Headers: map[string][]string{"X-From": {"test"}},
		Body:    &body,
	})
	if err != nil {
		t.Fatalf("Replay failed: %v", err)
	}
	if !detail.Replayed || detail.StatusCode != 200 || detail.RespBody != `{"echo":"ok"}` {
		t.Fatalf("unexpected replay detail: %+v", detail)
	}
}
