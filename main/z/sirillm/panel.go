package sirillm

import (
	"context"
	_ "embed"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"html"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/v2fly/v2ray-core/v5/main/z/rvstore"
)

//go:embed web_panel.html
var webPanelHTML string

//go:embed web_notice.html
var webNoticeHTML string

//go:embed web_catalog.json
var webCatalogJSON []byte

const (
	tokenHeader = "x-siri-token"
	tokenTTL    = 2 * time.Hour
	drawPrompt  = "a baby penguin on an ice floe, flat illustration"
)

var (
	webCatalog map[string]any
	reNonChat  = regexp.MustCompile(`(?i)(?:^|/)(?:text-)?embedding|embed-|whisper|tts-|dall-e|gpt-image|imagen|veo-|sora|omni-moderation|moderation|rerank|bge-|audio-|realtime|transcribe`)
)

func init() {
	_ = json.Unmarshal(webCatalogJSON, &webCatalog)
}

func (e *Engine) issueToken() string {
	tok := randomHex(16)
	e.tokenMu.Lock()
	if e.tokens == nil {
		e.tokens = make(map[string]time.Time)
	}
	now := time.Now()
	for k, exp := range e.tokens {
		if now.After(exp) {
			delete(e.tokens, k)
		}
	}
	e.tokens[tok] = now.Add(tokenTTL)
	e.tokenMu.Unlock()
	return tok
}

func (e *Engine) checkToken(tok string) bool {
	if tok == "" {
		return false
	}
	e.tokenMu.Lock()
	defer e.tokenMu.Unlock()
	exp, ok := e.tokens[tok]
	if !ok || time.Now().After(exp) {
		delete(e.tokens, tok)
		return false
	}
	// 滑动续期
	e.tokens[tok] = time.Now().Add(tokenTTL)
	return true
}

func pageHeaders(nonce string, withScript bool) http.Header {
	extra := ""
	if withScript {
		extra = fmt.Sprintf("script-src 'nonce-%s'; connect-src 'self'; ", nonce)
	}
	return http.Header{
		"Content-Type":            {"text/html; charset=utf-8"},
		"Cache-Control":           {"no-store"},
		"Content-Security-Policy": {fmt.Sprintf("default-src 'none'; style-src 'nonce-%s'; img-src data:; %sbase-uri 'none'; form-action 'none'; frame-ancestors 'none'", nonce, extra)},
		"X-Frame-Options":         {"DENY"},
		"X-Content-Type-Options":  {"nosniff"},
		"Referrer-Policy":         {"no-referrer"},
	}
}

func renderNotice(status int, heading string, lines []string) *HTTPResponse {
	nonce := randomHex(16)
	body := strings.ReplaceAll(webNoticeHTML, "__NONCE__", nonce)
	body = strings.ReplaceAll(body, "__HEADING__", html.EscapeString(heading))
	body = strings.ReplaceAll(body, "__LINES__", html.EscapeString(strings.Join(lines, "\n")))
	return &HTTPResponse{
		StatusCode: status,
		Header:     pageHeaders(nonce, false),
		Body:       []byte(body),
	}
}

func (e *Engine) handlePanel(ctx context.Context, method string, rawURL *url.URL, headers http.Header, body []byte) *HTTPResponse {
	path := rawURL.Path
	if path == EntryPath {
		tok := e.issueToken()
		return &HTTPResponse{
			StatusCode: http.StatusFound,
			Header: http.Header{
				"Location":      {"https://" + OAuthHost + PanelPathPrefix + "?t=" + tok},
				"Cache-Control": {"no-store"},
			},
		}
	}

	if path == PanelPathPrefix || path == strings.TrimSuffix(PanelPathPrefix, "/") {
		tok := strings.TrimSpace(rawURL.Query().Get("t"))
		if tok == "" {
			tok = e.issueToken()
			return &HTTPResponse{
				StatusCode: http.StatusFound,
				Header: http.Header{
					"Location":      {"https://" + OAuthHost + PanelPathPrefix + "?t=" + tok},
					"Cache-Control": {"no-store"},
				},
			}
		}
		if !e.checkToken(tok) {
			return renderNotice(http.StatusForbidden, "链接已过期", []string{
				"请重新打开 https://" + OAuthHost + EntryPath,
				"会生成新的设置面板链接。",
			})
		}
		nonce := randomHex(16)
		page := strings.ReplaceAll(webPanelHTML, "__NONCE__", nonce)
		page = strings.ReplaceAll(page, "__TOKEN__", tok)
		return &HTTPResponse{
			StatusCode: http.StatusOK,
			Header:     pageHeaders(nonce, true),
			Body:       []byte(page),
		}
	}

	if strings.HasPrefix(path, PanelPathPrefix+"api/") {
		if method != http.MethodPost {
			return jsonResp(http.StatusMethodNotAllowed, map[string]any{"ok": false, "error": "只支持 POST。"})
		}
		if site := strings.TrimSpace(headers.Get("Sec-Fetch-Site")); site != "" && site != "same-origin" {
			return jsonResp(http.StatusForbidden, map[string]any{"ok": false, "error": "不允许从别的网页调用。"})
		}
		if !e.checkToken(strings.TrimSpace(headers.Get(tokenHeader))) {
			return jsonResp(http.StatusUnauthorized, map[string]any{"ok": false, "error": "链接已过期，请重新打开设置面板。"})
		}
		action := strings.TrimPrefix(path, PanelPathPrefix+"api/")
		return e.handlePanelAPI(ctx, action, body)
	}

	return &HTTPResponse{
		StatusCode: http.StatusNotFound,
		Header:     http.Header{"Content-Type": {"text/plain; charset=utf-8"}},
		Body:       []byte("Not Found"),
	}
}

func (e *Engine) handlePanelAPI(ctx context.Context, action string, body []byte) *HTTPResponse {
	var payload map[string]any
	if len(strings.TrimSpace(string(body))) > 0 {
		if err := json.Unmarshal(body, &payload); err != nil {
			return jsonResp(http.StatusBadRequest, map[string]any{"ok": false, "error": "请求 JSON 格式有误"})
		}
	}
	if payload == nil {
		payload = map[string]any{}
	}

	switch action {
	case "state":
		return jsonResp(http.StatusOK, e.buildWebView(ctx))

	case "save":
		setMap, _ := payload["set"].(map[string]any)
		removeRaw, _ := payload["remove"].([]any)
		p := e.Profile()
		p = applyWebValues(p, setMap, removeRaw)
		p.Initialized = true
		e.mu.RLock()
		onSave := e.onSave
		e.mu.RUnlock()
		if onSave != nil {
			if err := onSave(p); err != nil {
				return jsonResp(http.StatusInternalServerError, map[string]any{"ok": false, "error": err.Error()})
			}
		} else {
			e.Apply(p)
		}
		return jsonResp(http.StatusOK, e.buildWebView(ctx))

	case "test":
		draft := e.Profile()
		if vals, ok := payload["values"].(map[string]any); ok {
			draft = applyWebValues(draft, vals, nil)
		}
		cfg := ResolveConfig(draft)
		if !cfg.OK {
			return jsonResp(http.StatusOK, map[string]any{"ok": false, "error": cfg.Error})
		}
		prompt, _ := payload["prompt"].(string)
		prompt = strings.TrimSpace(prompt)
		if prompt == "" {
			prompt = "请回复：pong"
		}
		start := time.Now()
		timeout := cfg.Timeout
		if timeout > 50 {
			timeout = 50
		}
		reply, err := CallModel(ctx, cfg, "你是测试助手，直接回答。", []Message{{Role: "user", Parts: []Part{{Type: "text", Text: prompt}}}}, nil, cfg.ServerTools, timeout)
		ms := time.Since(start).Milliseconds()
		e.recentMu.Lock()
		if err != nil {
			e.lastTest = &testRecord{Provider: cfg.Provider, Model: cfg.Model, OK: false, MS: ms, Error: err.Error(), At: time.Now()}
		} else {
			e.lastTest = &testRecord{Provider: cfg.Provider, Model: cfg.Model, OK: true, MS: ms, At: time.Now()}
		}
		e.recentMu.Unlock()
		if err != nil {
			return jsonResp(http.StatusOK, map[string]any{"ok": false, "label": cfg.Label, "model": cfg.Model, "ms": ms, "error": err.Error()})
		}
		res := map[string]any{"ok": true, "label": cfg.Label, "model": cfg.Model, "ms": ms, "reply": strings.TrimSpace(reply.Text)}
		if len(reply.Annotations) > 0 {
			sources := make([]map[string]string, 0, len(reply.Annotations))
			for _, a := range reply.Annotations {
				sources = append(sources, map[string]string{"title": a.URLCitation.Title, "url": a.URLCitation.URL})
			}
			res["sources"] = sources
		}
		return jsonResp(http.StatusOK, res)

	case "models":
		draft := e.Profile()
		if vals, ok := payload["values"].(map[string]any); ok {
			draft = applyWebValues(draft, vals, nil)
		}
		target, _ := payload["target"].(string)
		all, err := fetchModelList(ctx, draft, target)
		if err != nil {
			return jsonResp(http.StatusOK, map[string]any{"ok": false, "error": err.Error()})
		}
		if target == "image" {
			return jsonResp(http.StatusOK, map[string]any{"ok": true, "models": all, "hidden": []string{}})
		}
		var chatModels, hidden []string
		for _, id := range all {
			if reNonChat.MatchString(id) {
				hidden = append(hidden, id)
			} else {
				chatModels = append(chatModels, id)
			}
		}
		if chatModels == nil {
			chatModels = []string{}
		}
		if hidden == nil {
			hidden = []string{}
		}
		return jsonResp(http.StatusOK, map[string]any{"ok": true, "models": chatModels, "hidden": hidden})

	case "draw":
		draft := e.Profile()
		if vals, ok := payload["values"].(map[string]any); ok {
			draft = applyWebValues(draft, vals, nil)
		}
		cfg := ResolveConfig(draft)
		if draft.ImageProvider == "" {
			return jsonResp(http.StatusOK, map[string]any{"ok": false, "error": "还没有选绘图的服务商。"})
		}
		if !cfg.Image.OK {
			return jsonResp(http.StatusOK, map[string]any{"ok": false, "error": cfg.Image.Error})
		}
		prompt, _ := payload["prompt"].(string)
		prompt = strings.TrimSpace(prompt)
		if prompt == "" {
			prompt = drawPrompt
		}
		start := time.Now()
		imgBytes, err := GenerateImage(ctx, cfg.Image, cfg.ProxyURL, prompt, nil, 55)
		ms := time.Since(start).Milliseconds()
		if err != nil {
			return jsonResp(http.StatusOK, map[string]any{"ok": false, "label": cfg.Image.Label, "model": cfg.Image.Model, "ms": ms, "tasks": []any{}, "error": err.Error()})
		}
		mime, _, w, h := DescribeImage(imgBytes)
		return jsonResp(http.StatusOK, map[string]any{
			"ok":     true,
			"label":  cfg.Image.Label,
			"model":  cfg.Image.Model,
			"ms":     ms,
			"mime":   mime,
			"width":  w,
			"height": h,
			"size":   len(imgBytes),
			"b64":    base64.StdEncoding.EncodeToString(imgBytes),
			"tasks":  []any{},
		})

	case "balance":
		cfg := ResolveConfig(e.Profile())
		if !cfg.OK || cfg.Provider != "deepseek" {
			return jsonResp(http.StatusOK, map[string]any{"ok": true, "balance": nil})
		}
		bal := e.balance.GetBalance(ctx, cfg, true)
		var balVal any
		if bal != "" {
			balVal = bal
		}
		return jsonResp(http.StatusOK, map[string]any{
			"ok":          true,
			"balance":     balVal,
			"accountName": DescribeAccount(cfg, bal),
		})

	case "reset":
		p := rvstore.DefaultSiriLLMProfile()
		p.Enabled = true
		e.mu.RLock()
		onSave := e.onSave
		e.mu.RUnlock()
		if onSave != nil {
			_ = onSave(p)
		} else {
			e.Apply(p)
		}
		return jsonResp(http.StatusOK, e.buildWebView(ctx))

	case "clear-stats":
		e.reqCount.Store(0)
		e.okCount.Store(0)
		e.errCount.Store(0)
		e.passCount.Store(0)
		e.recentMu.Lock()
		e.recent = nil
		e.lastTest = nil
		e.recentMu.Unlock()
		return jsonResp(http.StatusOK, e.buildWebView(ctx))

	default:
		return jsonResp(http.StatusNotFound, map[string]any{"ok": false, "error": "未知接口：" + action})
	}
}

func maskSecret(key string) map[string]any {
	k := strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(key), "Bearer "))
	if k == "" {
		return nil
	}
	hint := ""
	if len(k) > 12 {
		hint = k[:4] + "…" + k[len(k)-4:]
	}
	return map[string]any{"hint": hint}
}

func boolTo01(b bool) string {
	if b {
		return "1"
	}
	return "0"
}

func (e *Engine) buildWebView(ctx context.Context) map[string]any {
	p := e.Profile()
	cfg := ResolveConfig(p)

	values := map[string]string{
		"Provider":           cfg.Provider,
		"GrokModel":          p.GrokModel,
		"ClaudeModel":        p.ClaudeModel,
		"OpenAIModel":        p.OpenAIModel,
		"GeminiModel":        p.GeminiModel,
		"DeepSeekModel":      p.DeepSeekModel,
		"RelayURL":           p.RelayURL,
		"RelayModel":         p.RelayModel,
		"RelayFormat":        p.RelayFormat,
		"ThinkingLevel":      p.ThinkingLevel,
		"WebSearch":          boolTo01(p.WebSearch),
		"ImageProvider":      p.ImageProvider,
		"ImageModel":         p.ImageModel,
		"ImageThinkingLevel": p.ImageThinkingLevel,
		"ImageEditURL":       "",
		"SystemPrompt":       p.SystemPrompt,
		"ComposePrompt":      p.ComposePrompt,
		"VisionPrompt":       p.VisionPrompt,
		"AccountText":        p.AccountText,
		"MaxTokens":          "",
		"Timeout":            strconv.Itoa(p.Timeout),
		"Policy":             p.ProxyURL,
		"LogLevel":           "INFO",
		"EnableChat":         boolTo01(p.EnableChat),
		"EnableCompose":      boolTo01(p.EnableCompose),
		"EnableVision":       boolTo01(p.EnableVision),
		"EnableAccount":      boolTo01(p.EnableAccount),
		"CustomIds":          "",
	}
	if p.MaxTokens > 0 {
		values["MaxTokens"] = strconv.Itoa(p.MaxTokens)
	}
	if p.ImageEditEnabled && p.RelayURL != "" {
		values["ImageEditURL"] = p.RelayURL
	}

	secrets := map[string]any{
		"GrokKey":     maskSecret(p.GrokKey),
		"ClaudeKey":   maskSecret(p.ClaudeKey),
		"OpenAIKey":   maskSecret(p.OpenAIKey),
		"GeminiKey":   maskSecret(p.GeminiKey),
		"DeepSeekKey": maskSecret(p.DeepSeekKey),
		"RelayKey":    maskSecret(p.RelayKey),
	}

	providers := []map[string]any{
		{"id": "grok", "label": "Grok", "arg": "Grok", "format": "responses", "model": "grok-4.7", "relay": false, "balance": false, "image": map[string]string{"model": "grok-imagine-image-2.0"}},
		{"id": "claude", "label": "Claude", "arg": "Claude", "format": "anthropic", "model": "claude-sonnet-5-5", "relay": false, "balance": false, "image": nil},
		{"id": "openai", "label": "ChatGPT", "arg": "OpenAI", "format": "responses", "model": "gpt-6-luna", "relay": false, "balance": false, "image": map[string]string{"model": "gpt-image-2.6-flare"}},
		{"id": "gemini", "label": "Gemini", "arg": "Gemini", "format": "gemini", "model": "gemini-3.5-flash-lite", "relay": false, "balance": false, "image": map[string]string{"model": "gemini-nano-banana-3"}},
		{"id": "deepseek", "label": "DeepSeek", "arg": "DeepSeek", "format": "openai", "model": "deepseek-flash", "relay": false, "balance": true, "image": nil},
		{"id": "relay", "label": "中转", "arg": "Relay", "format": "openai", "model": "", "relay": true, "balance": false, "image": map[string]string{"model": ""}},
	}

	features := []map[string]any{
		{"id": "vision", "arg": "EnableVision", "name": "视觉智能", "summary": "用相机对着东西拍一下，让设备告诉你这是什么。", "on": "打开：由你设置的模型识图并说明。这个模型必须能识图。", "off": "关闭：原样交给千问。", "basis": "请求的 User-Agent 以 VisualIntelligence 开头", "enabled": p.EnableVision},
		{"id": "compose", "arg": "EnableCompose", "name": "写作工具", "summary": "在备忘录、邮件、信息等里使用「写作工具」的「撰写」，让千问替你写文字。", "on": "打开：由你设置的模型来写，并给出三条修改建议。", "off": "关闭：原样交给千问。", "basis": "请求的 User-Agent 以 WritingTools 开头", "enabled": p.EnableCompose},
		{"id": "chat", "arg": "EnableChat", "name": "Siri 对话", "summary": "对 Siri 说「问千问……」「让千问……」这类话，Siri 会把问题交给千问回答。", "on": "打开：由你设置的模型回答，还能画图。", "off": "关闭：原样交给千问。", "basis": "请求的 User-Agent 以 Siri 开头", "enabled": p.EnableChat},
		{"id": "account", "arg": "EnableAccount", "name": "设置页账号名", "summary": "系统设置里千问的账号，原来显示的是手机号。", "on": "打开：改成「模型名 · 余额」。", "off": "关闭：显示千问原来的账号。", "basis": "请求账号信息的接口", "enabled": p.EnableAccount},
	}

	okCnt := e.okCount.Load()
	errCnt := e.errCount.Load()
	passCnt := e.passCount.Load()
	total := okCnt + errCnt
	var rate any
	if total > 0 {
		rate = int((okCnt * 100) / total)
	}

	e.recentMu.Lock()
	recentCopy := append([]RecentRecord(nil), e.recent...)
	lt := e.lastTest
	e.recentMu.Unlock()

	var totalMs int64
	var okSamples int64
	history := make([]map[string]any, 0, len(recentCopy))
	for _, r := range recentCopy {
		if r.OK {
			totalMs += r.Duration
			okSamples++
		}
		summary := fmt.Sprintf("%s · %s · %s", r.Feature, r.Provider, r.Model)
		if r.OK {
			summary += fmt.Sprintf("（%.1f 秒）", float64(r.Duration)/1000.0)
		} else if r.Error != "" {
			summary += " · " + r.Error
		}
		history = append(history, map[string]any{
			"time":    r.Time,
			"ok":      r.OK,
			"feature": r.Feature,
			"label":   r.Provider,
			"model":   r.Model,
			"ms":      r.Duration,
			"error":   r.Error,
			"text":    summary,
		})
	}
	avg := ""
	if okSamples > 0 {
		avg = fmt.Sprintf("%.1f 秒", float64(totalMs)/float64(okSamples)/1000.0)
	}

	var imgSummary any
	if p.ImageProvider != "" {
		if cfg.Image.OK {
			imgSummary = map[string]any{"ok": true, "label": cfg.Image.Label, "model": cfg.Image.Model}
		} else {
			imgSummary = map[string]any{"ok": false, "error": cfg.Image.Error}
		}
	}
	cfgSummary := map[string]any{
		"ok":    cfg.OK,
		"label": cfg.Label,
		"model": cfg.Model,
		"image": imgSummary,
	}
	if !cfg.OK {
		cfgSummary["error"] = cfg.Error
	}

	var balStr string
	if cfg.OK && cfg.Provider == "deepseek" {
		balStr = e.balance.GetBalance(ctx, cfg, false)
	}
	var balVal any
	if balStr != "" {
		balVal = balStr
	}

	testDesc := ""
	var testOK any
	if lt != nil && lt.Provider == cfg.Provider && lt.Model == cfg.Model {
		testOK = lt.OK
		if lt.OK {
			testDesc = fmt.Sprintf("连通正常（%.1f 秒）", float64(lt.MS)/1000.0)
		} else {
			testDesc = "测试失败：" + lt.Error
		}
	}

	view := map[string]any{
		"ok":        true,
		"version":   webCatalog["version"],
		"values":    values,
		"secrets":   secrets,
		"saved":     []string{},
		"providers": providers,
		"builtin": map[string]string{
			"plain":   DefaultSystemPrompt(false),
			"draw":    DefaultSystemPrompt(true),
			"compose": DefaultComposePrompt,
			"vision":  DefaultVisionPrompt,
		},
		"limits":          webCatalog["limits"],
		"defaults":        map[string]string{"userAgent": UserAgent},
		"formats":         webCatalog["formats"],
		"customFields":    webCatalog["customFields"],
		"templates":       webCatalog["templates"],
		"thinkingCatalog": webCatalog["thinkingCatalog"],
		"features":        features,
		"stats": map[string]any{
			"ok":      okCnt,
			"fail":    errCnt,
			"passed":  passCnt,
			"total":   total,
			"rate":    rate,
			"average": avg,
		},
		"imageTasks": []any{},
		"history":    history,
		"config":     cfgSummary,
		"status": map[string]any{
			"test":             testDesc,
			"testOk":           testOK,
			"balance":          balVal,
			"balanceSupported": cfg.OK && cfg.Provider == "deepseek",
			"accountName":      DescribeAccount(cfg, balStr),
		},
	}
	return view
}

func applyWebValues(p rvstore.SiriLLMProfile, setMap map[string]any, removeList []any) rvstore.SiriLLMProfile {
	d := rvstore.DefaultSiriLLMProfile()
	for _, r := range removeList {
		name, _ := r.(string)
		switch name {
		case "Provider":
			p.Provider = d.Provider
		case "GrokKey":
			p.GrokKey = ""
		case "GrokModel":
			p.GrokModel = ""
		case "ClaudeKey":
			p.ClaudeKey = ""
		case "ClaudeModel":
			p.ClaudeModel = ""
		case "OpenAIKey":
			p.OpenAIKey = ""
		case "OpenAIModel":
			p.OpenAIModel = ""
		case "GeminiKey":
			p.GeminiKey = ""
		case "GeminiModel":
			p.GeminiModel = ""
		case "DeepSeekKey":
			p.DeepSeekKey = ""
		case "DeepSeekModel":
			p.DeepSeekModel = ""
		case "RelayURL":
			p.RelayURL = ""
		case "RelayKey":
			p.RelayKey = ""
		case "RelayModel":
			p.RelayModel = ""
		case "RelayFormat":
			p.RelayFormat = d.RelayFormat
		case "ThinkingLevel":
			p.ThinkingLevel = ""
		case "WebSearch":
			p.WebSearch = false
		case "ImageProvider":
			p.ImageProvider = ""
		case "ImageModel":
			p.ImageModel = ""
		case "ImageThinkingLevel":
			p.ImageThinkingLevel = ""
		case "ImageEditURL":
			p.ImageEditEnabled = false
		case "SystemPrompt":
			p.SystemPrompt = ""
		case "ComposePrompt":
			p.ComposePrompt = ""
		case "VisionPrompt":
			p.VisionPrompt = ""
		case "AccountText":
			p.AccountText = d.AccountText
		case "MaxTokens":
			p.MaxTokens = 0
		case "Timeout":
			p.Timeout = d.Timeout
		case "Policy":
			p.ProxyURL = ""
		case "EnableChat":
			p.EnableChat = true
		case "EnableCompose":
			p.EnableCompose = true
		case "EnableVision":
			p.EnableVision = true
		case "EnableAccount":
			p.EnableAccount = true
		}
	}

	for k, raw := range setMap {
		v := strings.TrimSpace(fmt.Sprint(raw))
		if raw == nil {
			v = ""
		}
		switch k {
		case "Provider":
			if v != "" {
				p.Provider = strings.ToLower(v)
			}
		case "GrokKey":
			p.GrokKey = v
		case "GrokModel":
			p.GrokModel = v
		case "ClaudeKey":
			p.ClaudeKey = v
		case "ClaudeModel":
			p.ClaudeModel = v
		case "OpenAIKey":
			p.OpenAIKey = v
		case "OpenAIModel":
			p.OpenAIModel = v
		case "GeminiKey":
			p.GeminiKey = v
		case "GeminiModel":
			p.GeminiModel = v
		case "DeepSeekKey":
			p.DeepSeekKey = v
		case "DeepSeekModel":
			p.DeepSeekModel = v
		case "RelayURL":
			p.RelayURL = v
		case "RelayKey":
			p.RelayKey = v
		case "RelayModel":
			p.RelayModel = v
		case "RelayFormat":
			if v == "claude" {
				v = "anthropic"
			}
			p.RelayFormat = v
		case "ThinkingLevel":
			p.ThinkingLevel = v
		case "WebSearch":
			p.WebSearch = v == "1" || strings.EqualFold(v, "true")
		case "ImageProvider":
			p.ImageProvider = strings.ToLower(v)
		case "ImageModel":
			p.ImageModel = v
		case "ImageThinkingLevel":
			p.ImageThinkingLevel = v
		case "ImageEditURL":
			p.ImageEditEnabled = v != ""
		case "SystemPrompt":
			p.SystemPrompt = v
		case "ComposePrompt":
			p.ComposePrompt = v
		case "VisionPrompt":
			p.VisionPrompt = v
		case "AccountText":
			p.AccountText = v
		case "MaxTokens":
			if n, err := strconv.Atoi(v); err == nil && n >= 0 {
				p.MaxTokens = n
			} else if v == "" {
				p.MaxTokens = 0
			}
		case "Timeout":
			if n, err := strconv.Atoi(v); err == nil && n >= 10 && n <= 110 {
				p.Timeout = n
			}
		case "Policy":
			// 仅当填写了合法代理 URL 时写入 ProxyURL，防止误填策略名
			if v == "" || strings.HasPrefix(v, "http://") || strings.HasPrefix(v, "https://") || strings.HasPrefix(v, "socks5://") {
				p.ProxyURL = v
			}
		case "EnableChat":
			p.EnableChat = v != "0" && !strings.EqualFold(v, "false")
		case "EnableCompose":
			p.EnableCompose = v != "0" && !strings.EqualFold(v, "false")
		case "EnableVision":
			p.EnableVision = v != "0" && !strings.EqualFold(v, "false")
		case "EnableAccount":
			p.EnableAccount = v != "0" && !strings.EqualFold(v, "false")
		}
	}
	return p
}

func fetchModelList(ctx context.Context, p rvstore.SiriLLMProfile, target string) ([]string, error) {
	if target == "image" {
		if p.ImageProvider == "" {
			return nil, fmt.Errorf("还没有选绘图的服务商。")
		}
		if p.ImageModel == "" {
			p.ImageModel = "-"
		}
	} else if p.Provider == "relay" && p.RelayModel == "" {
		p.RelayModel = "-"
	}
	cfg := ResolveConfig(p)
	baseURL := cfg.BaseURL
	key := cfg.Key
	format := cfg.Format
	headers := cfg.Headers
	if target == "image" {
		if !cfg.Image.OK {
			return nil, fmt.Errorf("%s", cfg.Image.Error)
		}
		baseURL = cfg.Image.BaseURL
		key = cfg.Image.Key
		headers = cfg.Image.Headers
		if IsGeminiURL(baseURL) {
			format = "gemini"
		} else {
			format = "openai"
		}
	} else if !cfg.OK {
		return nil, fmt.Errorf("%s", cfg.Error)
	}

	reqHeaders := make(http.Header)
	reqHeaders.Set("Accept", "application/json")
	reqHeaders.Set("User-Agent", UserAgent)
	applyAuthHeaders(reqHeaders, format, key, cfg.ThirdParty || cfg.Provider == "relay")
	for k, v := range headers {
		reqHeaders.Set(k, v)
	}

	targetURL := joinEndpoint(apiRoot(baseURL), "/models")
	if format == "gemini" {
		targetURL = strings.TrimRight(apiRoot(baseURL), "/") + "/models?pageSize=200"
	}
	status, _, raw, err := doRequestWithRetry(ctx, cfg.ProxyURL, http.MethodGet, targetURL, reqHeaders, nil, 15)
	if err != nil {
		return nil, fmt.Errorf("连不上模型列表接口：%v", err)
	}
	if status < 200 || status >= 300 {
		return nil, fmt.Errorf("上游返回 %d：%s", status, extractErrorMessage(raw))
	}

	var obj map[string]any
	if err := json.Unmarshal(raw, &obj); err != nil {
		return nil, fmt.Errorf("模型列表返回的不是 JSON")
	}
	seen := map[string]bool{}
	var ids []string
	addID := func(id string) {
		id = strings.TrimSpace(strings.TrimPrefix(id, "models/"))
		if id != "" && !seen[id] {
			seen[id] = true
			ids = append(ids, id)
		}
	}
	if list, ok := obj["data"].([]any); ok {
		for _, item := range list {
			if m, ok := item.(map[string]any); ok {
				if id, ok := m["id"].(string); ok {
					addID(id)
				}
			}
		}
	}
	if list, ok := obj["models"].([]any); ok {
		for _, item := range list {
			if m, ok := item.(map[string]any); ok {
				if name, ok := m["name"].(string); ok {
					addID(name)
				} else if id, ok := m["id"].(string); ok {
					addID(id)
				}
			}
		}
	}
	sort.Strings(ids)
	return ids, nil
}

func jsonResp(status int, payload any) *HTTPResponse {
	b, _ := json.Marshal(payload)
	return &HTTPResponse{
		StatusCode: status,
		Header: http.Header{
			"Content-Type":           {"application/json; charset=utf-8"},
			"Cache-Control":          {"no-store"},
			"X-Content-Type-Options": {"nosniff"},
		},
		Body: b,
	}
}
