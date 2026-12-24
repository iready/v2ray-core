package sirillm

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"strings"
)

const (
	fallbackAccountID = "0"
	accountSeparator  = " · "
)

// ExtractAccountID 从 Authorization: Bearer <JWT> 中提取 sub 作为账号 ID。
func ExtractAccountID(headers http.Header) string {
	auth := strings.TrimSpace(headers.Get("Authorization"))
	if auth == "" {
		return fallbackAccountID
	}
	fields := strings.Fields(auth)
	token := fields[len(fields)-1]
	parts := strings.Split(token, ".")
	if len(parts) < 2 {
		return fallbackAccountID
	}
	decoded, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		decoded, err = base64.URLEncoding.DecodeString(parts[1])
		if err != nil {
			return fallbackAccountID
		}
	}
	var payload map[string]any
	if err := json.Unmarshal(decoded, &payload); err != nil {
		return fallbackAccountID
	}
	if sub, ok := payload["sub"]; ok && sub != nil {
		if s := strings.TrimSpace(strings.Trim(fmtString(sub), "\"")); s != "" {
			return s
		}
	}
	return fallbackAccountID
}

func fmtString(v any) string {
	switch x := v.(type) {
	case string:
		return x
	case json.Number:
		return x.String()
	default:
		b, _ := json.Marshal(x)
		return string(b)
	}
}

// RenderAccountName 按模板渲染账号名（含空占位符的段自动省略）。
func RenderAccountName(template, provider, model, balance string) string {
	vals := map[string]string{
		"provider": provider,
		"model":    model,
		"balance":  balance,
	}
	var kept []string
	for _, seg := range strings.Split(template, accountSeparator) {
		empty := false
		out := seg
		for k, v := range vals {
			ph := "{" + k + "}"
			if strings.Contains(out, ph) {
				if v == "" {
					empty = true
					break
				}
				out = strings.ReplaceAll(out, ph, v)
			}
		}
		if !empty {
			if t := strings.TrimSpace(out); t != "" {
				kept = append(kept, t)
			}
		}
	}
	return strings.Join(kept, accountSeparator)
}

// DescribeAccount 生成设置页显示的账号名。
func DescribeAccount(cfg ResolvedConfig, balance string) string {
	if !cfg.OK {
		label := cfg.Label
		if label == "" {
			label = "Siri 大模型"
		}
		return label + accountSeparator + "未配置"
	}
	if name := RenderAccountName(cfg.AccountText, cfg.Label, cfg.Model, balance); name != "" {
		return name
	}
	return cfg.Label
}
