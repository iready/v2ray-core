package rvstore

import "strings"

// SiriLLMProfile Siri 大模型接管配置，持久化在 ~/.rv/agent.json。
type SiriLLMProfile struct {
	Initialized bool `json:"initialized,omitempty"`
	Enabled     bool `json:"enabled"`

	// 服务商与密钥：grok | claude | openai | gemini | deepseek | relay
	Provider      string            `json:"provider,omitempty"`
	GrokKey       string            `json:"grok_key,omitempty"`
	GrokModel     string            `json:"grok_model,omitempty"`
	ClaudeKey     string            `json:"claude_key,omitempty"`
	ClaudeModel   string            `json:"claude_model,omitempty"`
	OpenAIKey     string            `json:"openai_key,omitempty"`
	OpenAIModel   string            `json:"openai_model,omitempty"`
	GeminiKey     string            `json:"gemini_key,omitempty"`
	GeminiModel   string            `json:"gemini_model,omitempty"`
	DeepSeekKey   string            `json:"deepseek_key,omitempty"`
	DeepSeekModel string            `json:"deepseek_model,omitempty"`
	RelayURL      string            `json:"relay_url,omitempty"`
	RelayKey      string            `json:"relay_key,omitempty"`
	RelayModel    string            `json:"relay_model,omitempty"`
	RelayFormat   string            `json:"relay_format,omitempty"` // openai | responses | anthropic | gemini
	RelayHeaders  map[string]string `json:"relay_headers,omitempty"`

	// 功能接管开关
	EnableChat    bool `json:"enable_chat"`
	EnableCompose bool `json:"enable_compose"`
	EnableVision  bool `json:"enable_vision"`
	EnableAccount bool `json:"enable_account"`

	// 增强能力
	WebSearch          bool   `json:"web_search"`
	ThinkingLevel      string `json:"thinking_level,omitempty"`
	ImageProvider      string `json:"image_provider,omitempty"` // "" | grok | openai | gemini | relay
	ImageModel         string `json:"image_model,omitempty"`
	ImageThinkingLevel string `json:"image_thinking_level,omitempty"`
	ImageEditEnabled   bool   `json:"image_edit_enabled,omitempty"`

	// 提示词与展示
	SystemPrompt  string `json:"system_prompt,omitempty"`
	ComposePrompt string `json:"compose_prompt,omitempty"`
	VisionPrompt  string `json:"vision_prompt,omitempty"`
	AccountText   string `json:"account_text,omitempty"`

	// 运行参数
	MaxTokens int    `json:"max_tokens,omitempty"`
	Timeout   int    `json:"timeout,omitempty"`   // 10..110 秒，默认 60
	ProxyURL  string `json:"proxy_url,omitempty"` // 可选上游代理（如 http://127.0.0.1:10809 或 socks5://127.0.0.1:10808）
}

func DefaultSiriLLMProfile() SiriLLMProfile {
	return SiriLLMProfile{
		Initialized:   true,
		Enabled:       false,
		Provider:      "deepseek",
		RelayFormat:   "openai",
		EnableChat:    true,
		EnableCompose: true,
		EnableVision:  true,
		EnableAccount: true,
		AccountText:   "{model} · {balance}",
		Timeout:       60,
	}
}

func normalizeSiriLLMProfile(p SiriLLMProfile) SiriLLMProfile {
	d := DefaultSiriLLMProfile()
	if !p.Initialized && !p.Enabled && p.Provider == "" && p.Timeout == 0 && !p.EnableChat && !p.EnableCompose && !p.EnableVision && !p.EnableAccount {
		return d
	}
	p.Initialized = true
	p.Provider = strings.ToLower(strings.TrimSpace(p.Provider))
	if p.Provider == "" {
		p.Provider = d.Provider
	}
	p.RelayFormat = strings.ToLower(strings.TrimSpace(p.RelayFormat))
	switch p.RelayFormat {
	case "openai", "responses", "anthropic", "gemini":
	default:
		p.RelayFormat = "openai"
	}
	p.ImageProvider = strings.ToLower(strings.TrimSpace(p.ImageProvider))
	p.ThinkingLevel = strings.TrimSpace(p.ThinkingLevel)
	p.ImageThinkingLevel = strings.TrimSpace(p.ImageThinkingLevel)
	p.AccountText = strings.TrimSpace(p.AccountText)
	if p.AccountText == "" {
		p.AccountText = d.AccountText
	}
	if p.Timeout == 0 {
		p.Timeout = d.Timeout
	} else if p.Timeout < 10 {
		p.Timeout = 10
	} else if p.Timeout > 110 {
		p.Timeout = 110
	}
	if p.MaxTokens < 0 {
		p.MaxTokens = 0
	}
	p.ProxyURL = strings.TrimSpace(p.ProxyURL)
	if len(p.RelayHeaders) > 0 {
		cleaned := make(map[string]string, len(p.RelayHeaders))
		for k, v := range p.RelayHeaders {
			k = strings.TrimSpace(k)
			if k != "" {
				cleaned[k] = strings.TrimSpace(v)
			}
		}
		p.RelayHeaders = cleaned
	}
	return p
}

func (p SiriLLMProfile) Clone() SiriLLMProfile {
	out := p
	if len(p.RelayHeaders) > 0 {
		out.RelayHeaders = make(map[string]string, len(p.RelayHeaders))
		for k, v := range p.RelayHeaders {
			out.RelayHeaders[k] = v
		}
	}
	return out
}
