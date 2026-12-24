package sirillm

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/v2fly/v2ray-core/v5/main/z/rvstore"
)

// HTTPResponse 拦截后直接返回给客户端的 HTTP 响应。
type HTTPResponse struct {
	StatusCode int
	Header     http.Header
	Body       []byte
}

// RecentRecord 最近一条被接管的请求记录。
type RecentRecord struct {
	Time     string `json:"time"`
	Feature  string `json:"feature"`
	Provider string `json:"provider"`
	Model    string `json:"model"`
	OK       bool   `json:"ok"`
	Duration int64  `json:"duration_ms"`
	Error    string `json:"error,omitempty"`
}

// Status 运行状态快照。
type Status struct {
	Enabled      bool           `json:"enabled"`
	Configured   bool           `json:"configured"`
	ConfigError  string         `json:"config_error,omitempty"`
	Provider     string         `json:"provider"`
	Label        string         `json:"label"`
	Model        string         `json:"model"`
	ImageEnabled bool           `json:"image_enabled"`
	ImageModel   string         `json:"image_model,omitempty"`
	WebSearch    bool           `json:"web_search"`
	RequestCount uint64         `json:"request_count"`
	SuccessCount uint64         `json:"success_count"`
	ErrorCount   uint64         `json:"error_count"`
	PassCount    uint64         `json:"pass_count"`
	Recent       []RecentRecord `json:"recent,omitempty"`
	PanelURL     string         `json:"panel_url"`
	Hosts        []string       `json:"hosts"`
}

// SaveCallback 当用户在内置设置面板保存配置时，用于落盘并同步刷新 mitmctl。
type SaveCallback func(profile rvstore.SiriLLMProfile) error

// Engine Siri 大模型接管核心引擎。
type Engine struct {
	mu       sync.RWMutex
	profile  rvstore.SiriLLMProfile
	sessions *SessionStore
	images   *ImageStore
	balance  *BalanceCache
	onSave   SaveCallback

	reqCount  atomic.Uint64
	okCount   atomic.Uint64
	errCount  atomic.Uint64
	passCount atomic.Uint64

	recentMu  sync.Mutex
	recent    []RecentRecord
	lastTest  *testRecord
	tokenMu   sync.Mutex
	tokens    map[string]time.Time
}

type testRecord struct {
	Provider string
	Model    string
	OK       bool
	MS       int64
	Error    string
	At       time.Time
}

var defaultEngine = &Engine{
	profile:  rvstore.DefaultSiriLLMProfile(),
	sessions: NewSessionStore(),
	images:   NewImageStore(),
	balance:  &BalanceCache{},
}

func Default() *Engine { return defaultEngine }

// SetSaveCallback 注册面板保存配置时的持久化回调。
func (e *Engine) SetSaveCallback(fn SaveCallback) {
	e.mu.Lock()
	e.onSave = fn
	e.mu.Unlock()
}

// Apply 应用最新配置。
func (e *Engine) Apply(p rvstore.SiriLLMProfile) {
	e.mu.Lock()
	e.profile = p.Clone()
	e.mu.Unlock()
}

// Profile 返回当前配置副本。
func (e *Engine) Profile() rvstore.SiriLLMProfile {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return e.profile.Clone()
}

// Enabled 返回是否已启用 Siri 大模型接管。
func (e *Engine) Enabled() bool {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return e.profile.Enabled
}

// Status 返回运行态统计。
func (e *Engine) Status() Status {
	p := e.Profile()
	cfg := ResolveConfig(p)
	e.recentMu.Lock()
	recentCopy := append([]RecentRecord(nil), e.recent...)
	e.recentMu.Unlock()
	return Status{
		Enabled:      p.Enabled,
		Configured:   cfg.OK,
		ConfigError:  cfg.Error,
		Provider:     cfg.Provider,
		Label:        cfg.Label,
		Model:        cfg.Model,
		ImageEnabled: cfg.Image.OK,
		ImageModel:   cfg.Image.Model,
		WebSearch:    p.WebSearch,
		RequestCount: e.reqCount.Load(),
		SuccessCount: e.okCount.Load(),
		ErrorCount:   e.errCount.Load(),
		PassCount:    e.passCount.Load(),
		Recent:       recentCopy,
		PanelURL:     "https://" + OAuthHost + EntryPath,
		Hosts:        []string{SiriHost, OAuthHost, ImageHost},
	}
}

func (e *Engine) recordRecent(rec RecentRecord) {
	e.recentMu.Lock()
	e.recent = append([]RecentRecord{rec}, e.recent...)
	if len(e.recent) > 20 {
		e.recent = e.recent[:20]
	}
	e.recentMu.Unlock()
}

// TestModel 测试当前配置的模型连通性。
func (e *Engine) TestModel(ctx context.Context, p rvstore.SiriLLMProfile) (replyText string, latencyMs int64, err error) {
	cfg := ResolveConfig(p)
	if !cfg.OK {
		return "", 0, fmt.Errorf("%s", cfg.Error)
	}
	start := time.Now()
	testMsg := []Message{{Role: "user", Parts: []Part{{Type: "text", Text: "请用一句话简短回复：连接成功"}}}}
	timeout := cfg.Timeout
	if timeout > 30 {
		timeout = 30
	}
	reply, err := CallModel(ctx, cfg, "你是测试助手，只做简短回复。", testMsg, nil, nil, timeout)
	ms := time.Since(start).Milliseconds()
	if err != nil {
		return "", ms, err
	}
	return strings.TrimSpace(reply.Text), ms, nil
}

// HandleHTTP 尝试拦截并处理一条 HTTP 请求。
// 返回 (resp, true) 表示由 Siri 大模型直接返回响应；返回 (nil, false) 表示原样放行给真实上游。
func (e *Engine) HandleHTTP(ctx context.Context, method string, rawURL *url.URL, headers http.Header, body []byte) (*HTTPResponse, bool) {
	if e == nil || rawURL == nil || !e.Enabled() {
		return nil, false
	}
	route := MatchRoute(rawURL.Host, rawURL.Path)
	switch route {
	case RouteRequest:
		return e.handleSiriRequest(ctx, rawURL, headers, body)
	case RouteAccount:
		return e.handleAccount(ctx, headers)
	case RouteImage:
		return e.handleImage(rawURL.Path)
	case RoutePanel:
		return e.handlePanel(ctx, method, rawURL, headers, body), true
	default:
		return nil, false
	}
}

func (e *Engine) handleAccount(ctx context.Context, headers http.Header) (*HTTPResponse, bool) {
	p := e.Profile()
	if !p.EnableAccount {
		e.passCount.Add(1)
		return nil, false
	}
	cfg := ResolveConfig(p)
	bal := ""
	if cfg.OK {
		bal = e.balance.GetBalance(ctx, cfg, false)
	}
	name := DescribeAccount(cfg, bal)
	payload, _ := json.Marshal(map[string]string{
		"id":   ExtractAccountID(headers),
		"name": name,
	})
	return &HTTPResponse{
		StatusCode: http.StatusOK,
		Header:     http.Header{"Content-Type": {"application/json; charset=utf-8"}},
		Body:       payload,
	}, true
}

func (e *Engine) handleImage(path string) (*HTTPResponse, bool) {
	m := reImagePath.FindStringSubmatch(path)
	if len(m) < 2 {
		return nil, false
	}
	img, ok := e.images.Get(m[1])
	if !ok {
		return &HTTPResponse{
			StatusCode: http.StatusNotFound,
			Header:     http.Header{"Content-Type": {"text/plain; charset=utf-8"}},
			Body:       []byte("Not Found"),
		}, true
	}
	return &HTTPResponse{
		StatusCode: http.StatusOK,
		Header: http.Header{
			"Content-Type":  {img.Mime},
			"Cache-Control": {"public, max-age=86400"},
		},
		Body: img.Data,
	}, true
}

func (e *Engine) handleSiriRequest(ctx context.Context, rawURL *url.URL, headers http.Header, body []byte) (*HTTPResponse, bool) {
	started := time.Now()
	p := e.Profile()

	var bodyObj map[string]any
	if err := json.Unmarshal(body, &bodyObj); err != nil {
		e.passCount.Add(1)
		log.Printf("[siri-llm] 请求体非 JSON，原样放行: %v", err)
		return nil, false
	}

	det := DetectRequest(bodyObj)
	feature := IdentifyFeature(headers, det.GroupID)
	if (feature == FeatureChat && !p.EnableChat) ||
		(feature == FeatureCompose && !p.EnableCompose) ||
		(feature == FeatureVision && !p.EnableVision) {
		e.passCount.Add(1)
		log.Printf("[siri-llm] 功能 %s 已关闭，原样放行", feature)
		return nil, false
	}

	asked := ParseSiriRequest(bodyObj, feature == FeatureChat)
	if len(asked) == 0 {
		e.passCount.Add(1)
		log.Printf("[siri-llm] 请求未解析出有效消息，原样放行")
		return nil, false
	}

	e.reqCount.Add(1)
	cfg := ResolveConfig(p)
	continueURL := cfg.Site
	if continueURL == "" {
		continueURL = FallbackSite
	}

	// 会话管理（首问新建，追问接上前文）
	reqSessionID := SessionIDOf(rawURL.Path)
	var sess SessionMeta
	var messages []Message
	if reqSessionID == "" {
		sess = SessionMeta{ID: NewSessionID(), Resumed: false}
		messages = asked
	} else {
		sess = SessionMeta{ID: reqSessionID, Resumed: true}
		hasAssistant := false
		for _, m := range asked {
			if m.Role == "assistant" {
				hasAssistant = true
				break
			}
		}
		if !hasAssistant {
			before := e.sessions.Recall(reqSessionID)
			messages = append(before, asked...)
		} else {
			messages = asked
		}
	}

	if !cfg.OK {
		e.errCount.Add(1)
		errText := strings.Join([]string{
			"Siri 大模型尚未配置完成",
			"原因：" + cfg.Error,
			"请在浏览器打开 https://" + OAuthHost + EntryPath + " 完成配置。",
		}, "\n")
		e.recordRecent(RecentRecord{
			Time:     started.Format("15:04:05"),
			Feature:  string(feature),
			Provider: cfg.Label,
			Model:    cfg.Model,
			OK:       false,
			Duration: time.Since(started).Milliseconds(),
			Error:    cfg.Error,
		})
		return sseResponse(buildTextOutcomeSSE(det, feature, errText, BlankRefinements, nil, messages, continueURL, sess)), true
	}

	deadline := started.Add(time.Duration(cfg.Timeout) * time.Second)
	var sseBody string
	var okFlag bool
	var errMsg string

	switch {
	case det.Mode == "compose":
		input := messages
		if !cfg.Vision {
			input = StripImages(messages, ImageNotice)
		}
		sys := cfg.ComposePrompt + "\n\n" + ComposeFormatInstruction
		left := max(1, int(time.Until(deadline).Seconds()))
		reply, err := CallModel(ctx, cfg, sys, input, nil, nil, left)
		if err != nil {
			errMsg = err.Error()
			txt := formatFailure(cfg, errMsg, "")
			sseBody = BuildComposeBody(txt, BlankRefinements, continueURL, det.ContentKey, sess)
		} else {
			bodyText, refs := SplitCompose(reply.Text)
			if bodyText == "" {
				errMsg = "模型没有返回内容。"
				sseBody = BuildComposeBody(formatFailure(cfg, errMsg, ""), BlankRefinements, continueURL, det.ContentKey, sess)
			} else {
				okFlag = true
				sseBody = BuildComposeBody(bodyText, refs, continueURL, det.ContentKey, sess)
				e.sessions.Remember(sess.ID, append(messages, Message{Role: "assistant", Parts: []Part{{Type: "text", Text: bodyText}}}))
			}
		}

	case feature == FeatureVision:
		if !cfg.Vision {
			errMsg = "当前模型不支持识图"
			txt := strings.Join([]string{
				"当前的模型不能识图",
				fmt.Sprintf("服务商：%s · %s", cfg.Label, cfg.Model),
				"视觉智能需要能识图的模型，Grok、Claude、ChatGPT、Gemini 和 DeepSeek 的 deepseek-flash 都可以。",
			}, "\n")
			sseBody = BuildSiriBody(txt, continueURL, VisionSummary(txt), SiriVisionModelID, sess, nil)
		} else {
			reply, err := AskModel(ctx, cfg, cfg.VisionPrompt, messages, nil, cfg.ServerTools, deadline)
			if err != nil {
				errMsg = err.Error()
				hint := ""
				if isImageRejected(err) {
					hint = "提示：这个模型可能不能识图，请换一个能识图的模型。"
				}
				txt := formatFailure(cfg, errMsg, hint)
				sseBody = BuildSiriBody(txt, continueURL, VisionSummary(txt), SiriVisionModelID, sess, nil)
			} else if strings.TrimSpace(reply.Text) == "" {
				errMsg = "模型没有返回内容。"
				txt := formatFailure(cfg, errMsg, "")
				sseBody = BuildSiriBody(txt, continueURL, VisionSummary(txt), SiriVisionModelID, sess, nil)
			} else {
				okFlag = true
				ans := strings.TrimSpace(reply.Text)
				sseBody = BuildSiriBody(ans, continueURL, VisionSummary(ans), SiriVisionModelID, sess, reply.Annotations)
				e.sessions.Remember(sess.ID, append(messages, Message{Role: "assistant", Parts: []Part{{Type: "text", Text: ans}}}))
			}
		}

	default: // chat
		sseBody, okFlag, errMsg = e.converseChat(ctx, cfg, messages, continueURL, sess, deadline)
	}

	if okFlag {
		e.okCount.Add(1)
	} else {
		e.errCount.Add(1)
	}
	e.recordRecent(RecentRecord{
		Time:     started.Format("15:04:05"),
		Feature:  string(feature),
		Provider: cfg.Label,
		Model:    cfg.Model,
		OK:       okFlag,
		Duration: time.Since(started).Milliseconds(),
		Error:    errMsg,
	})
	return sseResponse(sseBody), true
}

func (e *Engine) converseChat(ctx context.Context, cfg ResolvedConfig, messages []Message, continueURL string, sess SessionMeta, deadline time.Time) (string, bool, string) {
	input := messages
	if !cfg.Vision {
		input = StripImages(messages, ImageNotice)
	}
	canDraw := cfg.Image.OK
	split := cfg.ToolsExclusive && canDraw && len(cfg.ServerTools) > 0

	var tools []ToolDef
	var serverTools []any
	sys := cfg.SystemPrompt
	if canDraw {
		if split {
			tools = []ToolDef{ImageTool, SearchTool}
			sys = cfg.SystemPrompt + "\n用户询问最新新闻、天气、价格、汇率、赛事等实时信息或不确定的事实时，调用 search_web 工具上网搜索。"
		} else {
			tools = []ToolDef{ImageTool}
			serverTools = cfg.ServerTools
		}
	} else {
		serverTools = cfg.ServerTools
	}

	summary := DeriveSummary(messages)
	reply, err := AskModel(ctx, cfg, sys, input, tools, serverTools, deadline)
	if err != nil {
		hint := ""
		if isImageRejected(err) {
			hint = "提示：这个模型可能不能识图，请换一个能识图的模型。"
		}
		return BuildSiriBody(formatFailure(cfg, err.Error(), hint), continueURL, summary, SiriModelID, sess, nil), false, err.Error()
	}

	// 检查是否调用了画图工具
	for _, tc := range reply.ToolCalls {
		if tc.Name == ImageTool.Name {
			return e.handleDrawCall(ctx, cfg, messages, tc, reply.Text, summary, continueURL, sess, deadline)
		}
	}

	// 互斥模式下模型决定走联网搜索
	if split {
		wantsSearch := false
		for _, tc := range reply.ToolCalls {
			if tc.Name == SearchTool.Name {
				wantsSearch = true
				break
			}
		}
		if wantsSearch {
			if int(time.Until(deadline).Seconds()) >= minLeftSeconds {
				searchReply, serr := AskModel(ctx, cfg, DefaultSystemPrompt(false), input, nil, cfg.ServerTools, deadline)
				if serr == nil {
					reply = searchReply
				} else if strings.TrimSpace(reply.Text) == "" {
					return BuildSiriBody(formatFailure(cfg, serr.Error(), ""), continueURL, summary, SiriModelID, sess, nil), false, serr.Error()
				}
			}
		}
	}

	ans := strings.TrimSpace(reply.Text)
	if ans == "" {
		return BuildSiriBody(formatFailure(cfg, "模型没有返回内容。", ""), continueURL, summary, SiriModelID, sess, nil), false, "模型没有返回内容。"
	}
	e.sessions.Remember(sess.ID, append(messages, Message{Role: "assistant", Parts: []Part{{Type: "text", Text: ans}}}))
	return BuildSiriBody(ans, continueURL, summary, SiriModelID, sess, reply.Annotations), true, ""
}

func (e *Engine) handleDrawCall(ctx context.Context, cfg ResolvedConfig, messages []Message, tc ToolCall, replyText, summary, continueURL string, sess SessionMeta, deadline time.Time) (string, bool, string) {
	prompt, _ := tc.Arguments["prompt"].(string)
	prompt = strings.TrimSpace(prompt)
	if prompt == "" {
		prompt = UserText(messages)
	}
	caption, _ := tc.Arguments["caption"].(string)
	caption = strings.TrimSpace(caption)
	if caption == "" {
		caption = strings.TrimSpace(replyText)
	}
	if caption == "" {
		caption = prompt
	}
	failDraw := func(reason string) (string, bool, string) {
		txt := strings.Join([]string{
			"画图失败",
			fmt.Sprintf("绘图：%s · %s", cfg.Image.Label, cfg.Image.Model),
			"原因：" + reason,
		}, "\n")
		return BuildSiriBody(txt, continueURL, summary, SiriModelID, sess, nil), false, reason
	}
	if prompt == "" {
		return failDraw("模型没有给出画图的描述。")
	}
	left := int(time.Until(deadline).Seconds())
	if left < minLeftSeconds {
		return failDraw("等待时间不够了，请把超时时间调大一些。")
	}

	var refs []RefImage
	useInputVal, hasUseInput := tc.Arguments["use_input_images"].(bool)
	hasLatestPhoto := false
	if len(messages) > 0 {
		for _, p := range messages[len(messages)-1].Parts {
			if p.Type == "image" {
				hasLatestPhoto = true
				break
			}
		}
	}
	hasPrevGenerated := false
	if len(messages) >= 2 && messages[len(messages)-2].Role == "assistant" {
		for _, p := range messages[len(messages)-2].Parts {
			if p.Type == "image_ref" {
				hasPrevGenerated = true
				break
			}
		}
	}
	if (hasUseInput && useInputVal) || (!hasUseInput && (hasLatestPhoto || hasPrevGenerated) && CanEditImages(cfg.Image)) {
		refs = SourceImages(messages, e.images)
	}

	imgBytes, err := GenerateImage(ctx, cfg.Image, cfg.ProxyURL, prompt, refs, left)
	if err != nil {
		return failDraw(err.Error())
	}
	stored, imgURL := e.images.Save(imgBytes)
	e.sessions.Remember(sess.ID, append(messages, Message{
		Role: "assistant",
		Parts: []Part{
			{Type: "image_ref", ID: stored.ID, Mime: stored.Mime},
			{Type: "text", Text: caption},
		},
	}))
	return BuildSiriImageBody(imgURL, stored.Width, stored.Height, prompt, caption, summary, continueURL, sess), true, ""
}

func formatFailure(cfg ResolvedConfig, reason, hint string) string {
	lines := []string{
		"请求失败",
		fmt.Sprintf("服务商：%s · %s", cfg.Label, cfg.Model),
		"原因：" + reason,
	}
	if hint != "" {
		lines = append(lines, hint)
	}
	return strings.Join(lines, "\n")
}

func buildTextOutcomeSSE(det DetectedRequest, feature FeatureID, text string, refs []string, anns []Annotation, messages []Message, continueURL string, sess SessionMeta) string {
	if det.Mode == "compose" {
		return BuildComposeBody(text, refs, continueURL, det.ContentKey, sess)
	}
	if feature == FeatureVision {
		return BuildSiriBody(text, continueURL, VisionSummary(text), SiriVisionModelID, sess, anns)
	}
	return BuildSiriBody(text, continueURL, DeriveSummary(messages), SiriModelID, sess, anns)
}

func sseResponse(body string) *HTTPResponse {
	return &HTTPResponse{
		StatusCode: http.StatusOK,
		Header: http.Header{
			"Content-Type":  {"text/event-stream; charset=utf-8"},
			"Cache-Control": {"no-cache"},
		},
		Body: []byte(body),
	}
}
