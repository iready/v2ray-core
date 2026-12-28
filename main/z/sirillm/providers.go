package sirillm

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/v2fly/v2ray-core/v5/main/z/rvstore"
)

const (
	GeminiRoot       = "https://generativelanguage.googleapis.com/v1beta"
	AnthropicVersion = "2023-06-01"
	balanceCacheTTL  = 5 * time.Minute
)

var (
	reDeepSeekFlash = regexp.MustCompile(`(?i)^deepseek-flash$`)
	reDeepSeekText  = regexp.MustCompile(`(?i)^deepseek-v4-pro`)
	reGrokFast      = regexp.MustCompile(`(?i)^grok-4\.[3-7]$`)
	reGPTLuna       = regexp.MustCompile(`(?i)^gpt-6-luna$`)
	reGeminiFast    = regexp.MustCompile(`(?i)^(?:models/)?gemini-[34](?:\.\d+)?-`)
	reGeminiLite    = regexp.MustCompile(`(?i)(?:lite|image|tts|live)`)
	reGeminiModel   = regexp.MustCompile(`(?i)gemini`)
	reTrailingPath  = regexp.MustCompile(`/(?:chat/completions|messages|responses)$`)
)

// ImageConfig 解析后的绘图配置。
type ImageConfig struct {
	OK         bool
	Provider   string
	Label      string
	BaseURL    string
	Key        string
	Model      string
	Headers    map[string]string
	Extra      map[string]any
	OpenAIEdit bool
	Error      string
}

// ResolvedConfig 解析并校验后的完整运行配置。
type ResolvedConfig struct {
	OK             bool
	Error          string
	Provider       string
	Label          string
	Format         string // openai | responses | anthropic | gemini
	BaseURL        string
	Key            string
	Model          string
	Vision         bool
	ThirdParty     bool
	Site           string
	Headers        map[string]string
	Body           map[string]any
	ServerTools    []any
	ToolsExclusive bool
	Image          ImageConfig
	SystemPrompt   string
	ComposePrompt  string
	VisionPrompt   string
	AccountText    string
	MaxTokens      int
	Timeout        int
	ProxyURL       string
}

// NormalizeRelayURL 规范化中转地址：自动补 https:// 与 /v1（Google 与完整接口地址除外）。
func NormalizeRelayURL(raw, format string) string {
	u := strings.TrimSpace(raw)
	if u == "" {
		return ""
	}
	if !strings.Contains(u, "://") {
		u = "https://" + u
	}
	u = strings.TrimRight(u, "/")
	if IsGeminiURL(u) || format == "gemini" {
		return u
	}
	if reTrailingPath.MatchString(u) {
		return u
	}
	parsed, err := url.Parse(u)
	if err != nil {
		return u
	}
	if parsed.Path == "" || parsed.Path == "/" {
		return u + "/v1"
	}
	return u
}

func IsGeminiURL(raw string) bool {
	return strings.Contains(strings.ToLower(raw), "generativelanguage.googleapis.com")
}

func IsOpenAIURL(raw string) bool {
	return strings.Contains(strings.ToLower(raw), "api.openai.com")
}

func IsXAIURL(raw string) bool {
	return strings.Contains(strings.ToLower(raw), "api.x.ai")
}

func resolveServerTools(provider, format, model string) (tools []any, exclusive bool) {
	switch {
	case provider == "deepseek":
		if reDeepSeekFlash.MatchString(model) {
			return []any{
				map[string]any{"type": "deepseek_web_search"},
				map[string]any{"type": "deepseek_read_url"},
			}, true
		}
		return nil, false
	case format == "responses":
		return []any{map[string]any{"type": "web_search"}}, false
	case format == "gemini":
		return []any{map[string]any{"google_search": map[string]any{}}}, true
	case format == "anthropic":
		return []any{map[string]any{"type": "web_search_20250305", "name": "web_search", "max_uses": 5}}, reGeminiModel.MatchString(model)
	default:
		return nil, false
	}
}

func applyThinkingLevel(format, level string, body map[string]any) {
	lv := strings.ToLower(strings.TrimSpace(level))
	if lv == "" {
		return
	}
	switch format {
	case "responses":
		body["reasoning"] = map[string]any{"effort": lv}
	case "gemini":
		gc, _ := body["generationConfig"].(map[string]any)
		if gc == nil {
			gc = map[string]any{}
		}
		gc["thinkingConfig"] = map[string]any{"thinkingLevel": strings.ToUpper(lv)}
		body["generationConfig"] = gc
	case "anthropic":
		if lv == "off" || lv == "none" || lv == "disabled" {
			body["thinking"] = map[string]any{"type": "disabled"}
		} else {
			budget := 4096
			switch lv {
			case "low":
				budget = 2048
			case "medium":
				budget = 8192
			case "high":
				budget = 16000
			}
			body["thinking"] = map[string]any{"type": "enabled", "budget_tokens": budget}
		}
	default:
		if lv == "off" || lv == "none" || lv == "disabled" {
			body["thinking"] = map[string]any{"type": "disabled"}
		} else if lv == "on" || lv == "enabled" {
			body["thinking"] = map[string]any{"type": "enabled"}
		} else {
			body["reasoning_effort"] = lv
		}
	}
}

// ResolveConfig 将持久化配置解析为可执行配置。
func ResolveConfig(p rvstore.SiriLLMProfile) ResolvedConfig {
	provider := strings.ToLower(strings.TrimSpace(p.Provider))
	switch provider {
	case "xai":
		provider = "grok"
	case "anthropic":
		provider = "claude"
	case "gpt", "chatgpt":
		provider = "openai"
	case "google":
		provider = "gemini"
	case "custom", "中转":
		provider = "relay"
	case "":
		provider = "deepseek"
	}

	cfg := ResolvedConfig{
		Provider:    provider,
		Vision:      true,
		Body:        map[string]any{},
		AccountText: p.AccountText,
		MaxTokens:   p.MaxTokens,
		Timeout:     p.Timeout,
		ProxyURL:    p.ProxyURL,
	}
	if cfg.Timeout < 10 {
		cfg.Timeout = 60
	}
	if cfg.AccountText == "" {
		cfg.AccountText = "{model} · {balance}"
	}

	switch provider {
	case "grok":
		cfg.Label = "Grok"
		cfg.Format = "responses"
		cfg.BaseURL = "https://api.x.ai/v1"
		cfg.Key = strings.TrimSpace(p.GrokKey)
		cfg.Model = firstNonEmpty(p.GrokModel, "grok-4.7")
		cfg.Site = "https://grok.com"
		if reGrokFast.MatchString(cfg.Model) {
			cfg.Body["reasoning"] = map[string]any{"effort": "low"}
		}
	case "claude":
		cfg.Label = "Claude"
		cfg.Format = "anthropic"
		cfg.BaseURL = "https://api.anthropic.com/v1"
		cfg.Key = strings.TrimSpace(p.ClaudeKey)
		cfg.Model = firstNonEmpty(p.ClaudeModel, "claude-sonnet-5-5")
		cfg.Site = "https://claude.ai"
	case "openai":
		cfg.Label = "ChatGPT"
		cfg.Format = "responses"
		cfg.BaseURL = "https://api.openai.com/v1"
		cfg.Key = strings.TrimSpace(p.OpenAIKey)
		cfg.Model = firstNonEmpty(p.OpenAIModel, "gpt-6-luna")
		cfg.Site = "https://chatgpt.com"
		if reGPTLuna.MatchString(cfg.Model) {
			cfg.Body["reasoning"] = map[string]any{"effort": "low"}
		}
	case "gemini":
		cfg.Label = "Gemini"
		cfg.Format = "gemini"
		cfg.BaseURL = GeminiRoot
		cfg.Key = strings.TrimSpace(p.GeminiKey)
		cfg.Model = firstNonEmpty(p.GeminiModel, "gemini-3.5-flash-lite")
		cfg.Site = "https://gemini.google.com"
		if reGeminiFast.MatchString(cfg.Model) && !reGeminiLite.MatchString(cfg.Model) {
			cfg.Body["generationConfig"] = map[string]any{
				"thinkingConfig": map[string]any{"thinkingLevel": "LOW"},
			}
		}
	case "deepseek":
		cfg.Label = "DeepSeek"
		cfg.Format = "openai"
		cfg.BaseURL = "https://api.deepseek.com/v1"
		cfg.Key = strings.TrimSpace(p.DeepSeekKey)
		cfg.Model = firstNonEmpty(p.DeepSeekModel, "deepseek-flash")
		cfg.Site = "https://chat.deepseek.com"
		if reDeepSeekText.MatchString(cfg.Model) {
			cfg.Vision = false
		}
		cfg.Body["thinking"] = map[string]any{"type": "disabled"}
	case "relay":
		cfg.Label = "中转"
		cfg.Format = firstNonEmpty(p.RelayFormat, "openai")
		cfg.BaseURL = NormalizeRelayURL(p.RelayURL, cfg.Format)
		cfg.Key = strings.TrimSpace(p.RelayKey)
		cfg.Model = strings.TrimSpace(p.RelayModel)
		cfg.ThirdParty = true
		cfg.Headers = p.RelayHeaders
		cfg.Site = FallbackSite
	default:
		cfg.Error = fmt.Sprintf("不支持的服务商：%s", provider)
		return cfg
	}

	applyThinkingLevel(cfg.Format, p.ThinkingLevel, cfg.Body)

	if p.WebSearch {
		cfg.ServerTools, cfg.ToolsExclusive = resolveServerTools(cfg.Provider, cfg.Format, cfg.Model)
	}

	cfg.Image = resolveImageConfig(p)
	cfg.SystemPrompt = firstNonEmpty(p.SystemPrompt, DefaultSystemPrompt(cfg.Image.OK))
	cfg.ComposePrompt = firstNonEmpty(p.ComposePrompt, DefaultComposePrompt)
	cfg.VisionPrompt = firstNonEmpty(p.VisionPrompt, DefaultVisionPrompt)

	if cfg.BaseURL == "" {
		cfg.Error = "未填写中转接口地址（RelayURL）"
		return cfg
	}
	if cfg.Key == "" && cfg.Provider != "relay" {
		cfg.Error = fmt.Sprintf("未填写 %s 的 API 密钥", cfg.Label)
		return cfg
	}
	if cfg.Model == "" {
		cfg.Error = "未填写模型名称"
		return cfg
	}
	cfg.OK = true
	return cfg
}

func resolveImageConfig(p rvstore.SiriLLMProfile) ImageConfig {
	ip := strings.ToLower(strings.TrimSpace(p.ImageProvider))
	if ip == "" {
		return ImageConfig{}
	}
	ic := ImageConfig{
		Provider:   ip,
		Extra:      map[string]any{},
		OpenAIEdit: p.ImageEditEnabled,
	}
	switch ip {
	case "grok":
		ic.Label = "Grok"
		ic.BaseURL = "https://api.x.ai/v1"
		ic.Key = strings.TrimSpace(p.GrokKey)
		ic.Model = firstNonEmpty(p.ImageModel, "grok-imagine-image-2.0")
	case "openai":
		ic.Label = "ChatGPT"
		ic.BaseURL = "https://api.openai.com/v1"
		ic.Key = strings.TrimSpace(p.OpenAIKey)
		ic.Model = firstNonEmpty(p.ImageModel, "gpt-image-2.6-flare")
		if strings.HasPrefix(strings.ToLower(ic.Model), "gpt-image") {
			ic.Extra["output_format"] = "jpeg"
		}
	case "gemini":
		ic.Label = "Gemini"
		ic.BaseURL = GeminiRoot
		ic.Key = strings.TrimSpace(p.GeminiKey)
		ic.Model = firstNonEmpty(p.ImageModel, "gemini-nano-banana-3")
		lv := strings.ToUpper(strings.TrimSpace(p.ImageThinkingLevel))
		if lv == "" {
			lv = "MINIMAL"
		}
		ic.Extra["thinkingConfig"] = map[string]any{"thinkingLevel": lv}
	case "relay":
		ic.Label = "中转"
		ic.BaseURL = NormalizeRelayURL(p.RelayURL, "openai")
		ic.Key = strings.TrimSpace(p.RelayKey)
		ic.Model = strings.TrimSpace(p.ImageModel)
		ic.Headers = p.RelayHeaders
		if strings.HasPrefix(strings.ToLower(ic.Model), "gpt-image") && !IsGeminiURL(ic.BaseURL) {
			ic.Extra["output_format"] = "jpeg"
		}
	default:
		ic.Error = fmt.Sprintf("不支持的绘图服务商：%s", ip)
		return ic
	}
	if ic.BaseURL == "" || ic.Model == "" || (ic.Key == "" && ic.Provider != "relay") {
		ic.Error = "绘图配置不完整"
		return ic
	}
	ic.OK = true
	return ic
}

func firstNonEmpty(values ...string) string {
	for _, v := range values {
		if t := strings.TrimSpace(v); t != "" {
			return t
		}
	}
	return ""
}

// newHTTPClient 创建用于调用上游模型/绘图/余额的 HTTP 客户端。
func newHTTPClient(proxyURL string, timeout time.Duration) *http.Client {
	tr := &http.Transport{
		TLSClientConfig:     &tls.Config{MinVersion: tls.VersionTLS12},
		ForceAttemptHTTP2:   true,
		MaxIdleConns:        16,
		IdleConnTimeout:     60 * time.Second,
		TLSHandshakeTimeout: 15 * time.Second,
	}
	if pu := strings.TrimSpace(proxyURL); pu != "" {
		if parsed, err := url.Parse(pu); err == nil {
			tr.Proxy = http.ProxyURL(parsed)
		}
	} else {
		tr.Proxy = http.ProxyFromEnvironment
	}
	return &http.Client{
		Transport: tr,
		Timeout:   timeout,
	}
}

// --- 余额查询（带缓存） ---

type balanceEntry struct {
	id        string
	text      string
	fetchedAt time.Time
}

type BalanceCache struct {
	mu    sync.Mutex
	entry balanceEntry
}

func keyFingerprint(key string) string {
	var h uint32 = 5381
	for i := 0; i < len(key); i++ {
		h = ((h << 5) + h) + uint32(key[i])
	}
	return fmt.Sprintf("%x", h)
}

func formatMoney(currency, val string) string {
	f, err := strconv.ParseFloat(strings.TrimSpace(val), 64)
	if err != nil {
		return ""
	}
	switch strings.ToUpper(currency) {
	case "CNY":
		return fmt.Sprintf("¥%.2f", f)
	case "USD":
		return fmt.Sprintf("$%.2f", f)
	default:
		return fmt.Sprintf("%.2f %s", f, currency)
	}
}

// GetBalance 查询服务商余额（目前支持 DeepSeek），失败时退回缓存或空字符串。
func (b *BalanceCache) GetBalance(ctx context.Context, cfg ResolvedConfig, force bool) string {
	if cfg.Provider != "deepseek" || cfg.Key == "" {
		return ""
	}
	id := cfg.Provider + ":" + keyFingerprint(cfg.Key)
	b.mu.Lock()
	cached := b.entry
	b.mu.Unlock()
	if !force && cached.id == id && time.Since(cached.fetchedAt) < balanceCacheTTL {
		return cached.text
	}

	reqCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, "https://api.deepseek.com/user/balance", nil)
	if err != nil {
		return cached.text
	}
	req.Header.Set("Authorization", "Bearer "+cfg.Key)
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", UserAgent)

	resp, err := newHTTPClient(cfg.ProxyURL, 5*time.Second).Do(req)
	if err != nil {
		if cached.id == id {
			return cached.text
		}
		return ""
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		if cached.id == id {
			return cached.text
		}
		return ""
	}
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
	var parsed struct {
		IsAvailable  *bool `json:"is_available"`
		BalanceInfos []struct {
			Currency     string `json:"currency"`
			TotalBalance string `json:"total_balance"`
		} `json:"balance_infos"`
	}
	if err := json.Unmarshal(raw, &parsed); err != nil {
		return cached.text
	}
	var parts []string
	for _, info := range parsed.BalanceInfos {
		if m := formatMoney(info.Currency, info.TotalBalance); m != "" {
			parts = append(parts, m)
		}
	}
	text := strings.Join(parts, " / ")
	if text != "" && parsed.IsAvailable != nil && !*parsed.IsAvailable {
		text += "（余额不足）"
	}
	if text != "" {
		b.mu.Lock()
		b.entry = balanceEntry{id: id, text: text, fetchedAt: time.Now()}
		b.mu.Unlock()
	}
	return text
}
