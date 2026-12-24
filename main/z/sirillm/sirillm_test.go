package sirillm

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/v2fly/v2ray-core/v5/main/z/rvstore"
)

func TestRoutesAndHosts(t *testing.T) {
	if !IsSiriHost("prod-yabuli.qianwen.com:443") || !IsSiriHost("oauth2-open.qianwen.com") || !IsSiriHost("yabuli-sh-prod.oss-cn-shanghai.aliyuncs.com") {
		t.Fatal("expected Siri hosts to match")
	}
	if IsSiriHost("example.com") {
		t.Fatal("unexpected match for example.com")
	}
	if MatchRoute(SiriHost, "/v1/sessions/responses") != RouteRequest {
		t.Fatal("expected RouteRequest for initial turn")
	}
	if MatchRoute(SiriHost, "/v1/sessions/sess_abc-123/responses") != RouteRequest {
		t.Fatal("expected RouteRequest for follow-up turn")
	}
	if MatchRoute(OAuthHost, "/gateway/oauth2/me") != RouteAccount {
		t.Fatal("expected RouteAccount")
	}
	if MatchRoute(OAuthHost, "/gateway/oauth/banned") != RoutePanel || MatchRoute(OAuthHost, "/siri-llm/api/state") != RoutePanel {
		t.Fatal("expected RoutePanel")
	}
	if MatchRoute(ImageHost, ImagePathPrefix+"0123abcd.png") != RouteImage {
		t.Fatal("expected RouteImage")
	}
	if MatchRoute(ImageHost, "/yabuli/image-generation/prod/final/2026-12-24/real.png") != RouteNone {
		t.Fatal("real qianwen images should not be intercepted")
	}
}

func TestCleanSpeechAndStripThinking(t *testing.T) {
	if got := CleanSpeech("嘿 Siri，帮我问千问今天北京天气怎么样"); got != "今天北京天气怎么样" {
		t.Fatalf("unexpected clean speech: %q", got)
	}
	if got := CleanSpeech("千问是什么"); got != "千问是什么" {
		t.Fatalf("should keep topic mention: %q", got)
	}
	if got := StripThinking("  <think>内部推理</think>\n真正回答"); got != "真正回答" {
		t.Fatalf("unexpected strip thinking: %q", got)
	}
	if got := StripThinking("正文里提到 <think> 标签"); got != "正文里提到 <think> 标签" {
		t.Fatalf("should not strip mid-text tag: %q", got)
	}
}

func TestSplitComposeAndAccount(t *testing.T) {
	body, refs := SplitCompose("这是正文内容。\n@@@\n1. 更简短\n- 更正式\n")
	if body != "这是正文内容。" {
		t.Fatalf("unexpected compose body: %q", body)
	}
	if len(refs) != 3 || refs[0] != "更简短" || refs[1] != "更正式" {
		t.Fatalf("unexpected refinements: %#v", refs)
	}

	jwtPayload := base64.RawURLEncoding.EncodeToString([]byte(`{"sub":"user_9527"}`))
	h := http.Header{"Authorization": {"Bearer header." + jwtPayload + ".sig"}}
	if id := ExtractAccountID(h); id != "user_9527" {
		t.Fatalf("unexpected account id: %q", id)
	}
	if name := RenderAccountName("{model} · {balance}", "DeepSeek", "deepseek-flash", ""); name != "deepseek-flash" {
		t.Fatalf("unexpected rendered account name: %q", name)
	}
	if name := RenderAccountName("{model} · {balance}", "DeepSeek", "deepseek-flash", "¥12.34"); name != "deepseek-flash · ¥12.34" {
		t.Fatalf("unexpected rendered account name with balance: %q", name)
	}
}

func TestEndToEndChatFollowUpAndPanel(t *testing.T) {
	var seenMessages int
	mockLLM := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req map[string]any
		_ = json.NewDecoder(r.Body).Decode(&req)
		if msgs, ok := req["messages"].([]any); ok {
			seenMessages = len(msgs)
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"choices": []any{
				map[string]any{
					"message": map[string]any{
						"role":    "assistant",
						"content": "<think>思考</think>你好，这是本地 v2ray-core 接管后的回答。",
						"annotations": []any{
							map[string]any{"url_citation": map[string]any{"url": "https://example.com/news", "title": "示例来源"}},
						},
					},
				},
			},
		})
	}))
	defer mockLLM.Close()

	eng := &Engine{
		sessions: NewSessionStore(),
		images:   NewImageStore(),
		balance:  &BalanceCache{},
	}
	p := rvstore.DefaultSiriLLMProfile()
	p.Enabled = true
	p.Provider = "relay"
	p.RelayURL = mockLLM.URL
	p.RelayKey = "sk-test"
	p.RelayModel = "test-model"
	p.RelayFormat = "openai"
	eng.Apply(p)

	// 1. 首问
	u1, _ := url.Parse("https://" + SiriHost + "/v1/sessions/responses")
	reqBody1 := []byte(`{"input":[{"type":"message","message":{"role":"user","content":"嘿 Siri，问千问你好"}}]}`)
	resp1, handled := eng.HandleHTTP(context.Background(), http.MethodPost, u1, http.Header{"User-Agent": {"Siri (Mac - Version 27.3.1)"}}, reqBody1)
	if !handled || resp1 == nil || resp1.StatusCode != http.StatusOK {
		t.Fatalf("expected handled 200, got handled=%v resp=%v", handled, resp1)
	}
	sse := string(resp1.Body)
	if !strings.Contains(sse, "event: session.created") || !strings.Contains(sse, "你好，这是本地 v2ray-core 接管后的回答。") {
		t.Fatalf("unexpected SSE body: %s", sse)
	}
	if !strings.Contains(sse, "https://example.com/news") {
		t.Fatalf("expected citation annotation in SSE: %s", sse)
	}
	if seenMessages != 2 { // system + 1 user
		t.Fatalf("expected 2 messages on first turn, got %d", seenMessages)
	}

	// 提取 session_id 验证追问
	var sessionID string
	for _, line := range strings.Split(sse, "\n") {
		if strings.HasPrefix(line, "data:") && strings.Contains(line, `"session.created"`) {
			var frame map[string]any
			if err := json.Unmarshal([]byte(strings.TrimPrefix(line, "data:")), &frame); err == nil {
				if sc, ok := frame["session.created"].(map[string]any); ok {
					sessionID, _ = sc["id"].(string)
				}
			}
		}
	}
	if sessionID == "" {
		t.Fatal("failed to extract session_id")
	}

	// 2. 追问（应带上前文 user + assistant + 新 user，加上 system 共 4 条）
	u2, _ := url.Parse("https://" + SiriHost + "/v1/sessions/" + sessionID + "/responses")
	reqBody2 := []byte(`{"input":[{"type":"message","message":{"role":"user","content":"再详细说说"}}]}`)
	resp2, handled := eng.HandleHTTP(context.Background(), http.MethodPost, u2, http.Header{"User-Agent": {"Siri (Mac - Version 27.3.1)"}}, reqBody2)
	if !handled || resp2 == nil || resp2.StatusCode != http.StatusOK {
		t.Fatal("expected handled follow-up")
	}
	if strings.Contains(string(resp2.Body), "event: session.created") {
		t.Fatal("follow-up should not emit session.created")
	}
	if seenMessages != 4 {
		t.Fatalf("expected 4 messages on follow-up turn, got %d", seenMessages)
	}

	// 3. 面板入口重定向与原版 API
	uEntry, _ := url.Parse("https://" + OAuthHost + EntryPath)
	respEntry, handled := eng.HandleHTTP(context.Background(), http.MethodGet, uEntry, http.Header{}, nil)
	loc := respEntry.Header.Get("Location")
	if !handled || respEntry.StatusCode != http.StatusFound || !strings.HasPrefix(loc, "https://"+OAuthHost+PanelPathPrefix+"?t=") {
		t.Fatalf("unexpected panel entry response: %#v", respEntry)
	}
	uPanel, _ := url.Parse(loc)
	tok := uPanel.Query().Get("t")
	respPage, handled := eng.HandleHTTP(context.Background(), http.MethodGet, uPanel, http.Header{}, nil)
	if !handled || respPage.StatusCode != http.StatusOK || !strings.Contains(string(respPage.Body), tok) {
		t.Fatalf("unexpected panel page response: status=%d", respPage.StatusCode)
	}
	uState, _ := url.Parse("https://" + OAuthHost + PanelPathPrefix + "api/state")
	stateHeaders := make(http.Header)
	stateHeaders.Set(tokenHeader, tok)
	respState, handled := eng.HandleHTTP(context.Background(), http.MethodPost, uState, stateHeaders, []byte(`{}`))
	if !handled || respState.StatusCode != http.StatusOK || !strings.Contains(string(respState.Body), `"providers"`) {
		t.Fatalf("unexpected panel state response: status=%d body=%s", respState.StatusCode, string(respState.Body))
	}

	// 4. 账号信息接口
	uAcc, _ := url.Parse("https://" + OAuthHost + "/gateway/oauth2/me")
	respAcc, handled := eng.HandleHTTP(context.Background(), http.MethodGet, uAcc, http.Header{}, nil)
	if !handled || respAcc.StatusCode != http.StatusOK || !strings.Contains(string(respAcc.Body), "test-model") {
		t.Fatalf("unexpected account response: %s", string(respAcc.Body))
	}
}
