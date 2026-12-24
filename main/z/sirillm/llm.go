package sirillm

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"
)

const (
	anthropicDefaultMaxTokens = 16000
	maxCitations              = 20
	minRetrySeconds           = 10
	minLeftSeconds            = 5
)

// UpstreamError 模型或绘图接口返回的错误（Message 可直接展示给用户）。
type UpstreamError struct {
	Message string
	Status  int
}

func (e *UpstreamError) Error() string { return e.Message }

// ToolDef 客户端工具定义（generate_image / search_web）。
type ToolDef struct {
	Name        string
	Description string
	Parameters  map[string]any
}

// ToolCall 模型返回的工具调用。
type ToolCall struct {
	Name      string
	Arguments map[string]any
}

// ModelReply 模型返回的完整结果。
type ModelReply struct {
	Text        string
	ToolCalls   []ToolCall
	Annotations []Annotation
}

var (
	reToolsRejected = regexp.MustCompile(`(?i)tool|function|web.?search|google.?search|工具`)
	reImageRejected = regexp.MustCompile(`(?i)image|vision|multimodal|multi-modal|input_image|inline_?data|图`)
	reDropped       = regexp.MustCompile(`(?i)\bEOF\b|connection reset|broken pipe|socket hang up|socket closed|stream closed|unexpected end`)
	reSSEStart      = regexp.MustCompile(`^\s*(?:data|event):`)
	reThinkOpen     = regexp.MustCompile(`(?i)^\s*<(think|thinking|thought|reasoning)>`)
	reHTTPURL       = regexp.MustCompile(`(?i)^https?://\S+$`)
)

func isToolsRejected(err error) bool {
	var ue *UpstreamError
	if !errors.As(err, &ue) {
		return false
	}
	return (ue.Status == 400 || ue.Status == 404 || ue.Status == 422) && reToolsRejected.MatchString(ue.Message)
}

func isImageRejected(err error) bool {
	var ue *UpstreamError
	if !errors.As(err, &ue) {
		return false
	}
	return (ue.Status == 400 || ue.Status == 415 || ue.Status == 422) && reImageRejected.MatchString(ue.Message)
}

func apiRoot(baseURL string) string {
	return reTrailingPath.ReplaceAllString(strings.TrimRight(strings.TrimSpace(baseURL), "/"), "")
}

func joinEndpoint(baseURL, path string) string {
	base := strings.TrimRight(strings.TrimSpace(baseURL), "/")
	if strings.HasSuffix(base, path) {
		return base
	}
	return base + path
}

func geminiEndpoint(baseURL, model string) string {
	root := strings.TrimSuffix(apiRoot(baseURL), "/openai")
	root = strings.TrimSuffix(root, "/OPENAI")
	m := strings.TrimPrefix(model, "models/")
	return fmt.Sprintf("%s/models/%s:generateContent", root, url.PathEscape(m))
}

func applyAuthHeaders(h http.Header, format, key string, thirdParty bool) {
	switch format {
	case "anthropic":
		h.Set("anthropic-version", AnthropicVersion)
		if key != "" {
			h.Set("x-api-key", key)
			if thirdParty {
				h.Set("Authorization", "Bearer "+key)
			}
		}
	case "gemini":
		if key != "" {
			h.Set("x-goog-api-key", key)
		}
	default:
		if key != "" {
			h.Set("Authorization", "Bearer "+key)
		}
	}
}

func modelParts(parts []Part) []Part {
	out := make([]Part, 0, len(parts))
	for _, p := range parts {
		if p.Type != "image_ref" {
			out = append(out, p)
		}
	}
	return out
}

func openAIContent(parts []Part) any {
	list := modelParts(parts)
	allText := true
	for _, p := range list {
		if p.Type != "text" {
			allText = false
			break
		}
	}
	if allText {
		texts := make([]string, 0, len(list))
		for _, p := range list {
			texts = append(texts, p.Text)
		}
		return strings.Join(texts, "\n")
	}
	out := make([]any, 0, len(list))
	for _, p := range list {
		if p.Type == "text" {
			out = append(out, map[string]any{"type": "text", "text": p.Text})
		} else {
			out = append(out, map[string]any{
				"type":      "image_url",
				"image_url": map[string]any{"url": fmt.Sprintf("data:%s;base64,%s", p.Mime, p.Data)},
			})
		}
	}
	return out
}

func geminiSchema(v any) any {
	switch x := v.(type) {
	case map[string]any:
		out := make(map[string]any, len(x))
		for k, val := range x {
			if k == "type" {
				if s, ok := val.(string); ok {
					out[k] = strings.ToUpper(s)
					continue
				}
			}
			out[k] = geminiSchema(val)
		}
		return out
	case []any:
		out := make([]any, len(x))
		for i, item := range x {
			out[i] = geminiSchema(item)
		}
		return out
	default:
		return v
	}
}

// BuildLLMRequest 按服务商格式构造 HTTP 请求地址、请求头和 JSON 请求体。
func BuildLLMRequest(cfg ResolvedConfig, system string, messages []Message, tools []ToolDef, serverTools []any) (string, http.Header, []byte, error) {
	headers := make(http.Header)
	headers.Set("Content-Type", "application/json")
	headers.Set("Accept", "application/json")
	headers.Set("User-Agent", UserAgent)
	applyAuthHeaders(headers, cfg.Format, cfg.Key, cfg.ThirdParty || cfg.Provider == "relay")
	for k, v := range cfg.Headers {
		headers.Set(k, v)
	}

	mergeBody := func(body map[string]any) ([]byte, error) {
		for k, v := range cfg.Body {
			body[k] = v
		}
		return json.Marshal(body)
	}

	switch cfg.Format {
	case "anthropic":
		msgs := make([]any, 0, len(messages))
		for _, m := range messages {
			blocks := make([]any, 0, len(m.Parts))
			for _, p := range modelParts(m.Parts) {
				if p.Type == "text" {
					blocks = append(blocks, map[string]any{"type": "text", "text": p.Text})
				} else {
					blocks = append(blocks, map[string]any{
						"type": "image",
						"source": map[string]any{
							"type":       "base64",
							"media_type": p.Mime,
							"data":       p.Data,
						},
					})
				}
			}
			msgs = append(msgs, map[string]any{"role": m.Role, "content": blocks})
		}
		maxTokens := cfg.MaxTokens
		if maxTokens <= 0 {
			maxTokens = anthropicDefaultMaxTokens
		}
		body := map[string]any{
			"model":      cfg.Model,
			"max_tokens": maxTokens,
			"system":     system,
			"messages":   msgs,
		}
		var allTools []any
		for _, t := range tools {
			allTools = append(allTools, map[string]any{
				"name":         t.Name,
				"description":  t.Description,
				"input_schema": t.Parameters,
			})
		}
		allTools = append(allTools, serverTools...)
		if len(allTools) > 0 {
			body["tools"] = allTools
		}
		raw, err := mergeBody(body)
		return joinEndpoint(cfg.BaseURL, "/messages"), headers, raw, err

	case "gemini":
		contents := make([]any, 0, len(messages))
		for _, m := range messages {
			role := "user"
			if m.Role == "assistant" {
				role = "model"
			}
			parts := make([]any, 0, len(m.Parts))
			for _, p := range modelParts(m.Parts) {
				if p.Type == "text" {
					parts = append(parts, map[string]any{"text": p.Text})
				} else {
					parts = append(parts, map[string]any{
						"inlineData": map[string]any{"mimeType": p.Mime, "data": p.Data},
					})
				}
			}
			contents = append(contents, map[string]any{"role": role, "parts": parts})
		}
		body := map[string]any{
			"systemInstruction": map[string]any{"parts": []any{map[string]any{"text": system}}},
			"contents":          contents,
		}
		gc := map[string]any{}
		if cfg.MaxTokens > 0 {
			gc["maxOutputTokens"] = cfg.MaxTokens
		}
		if cfgGC, ok := cfg.Body["generationConfig"].(map[string]any); ok {
			for k, v := range cfgGC {
				gc[k] = v
			}
		}
		if len(gc) > 0 {
			body["generationConfig"] = gc
		}
		var gTools []any
		if len(tools) > 0 {
			decls := make([]any, 0, len(tools))
			for _, t := range tools {
				decls = append(decls, map[string]any{
					"name":        t.Name,
					"description": t.Description,
					"parameters":  geminiSchema(t.Parameters),
				})
			}
			gTools = append(gTools, map[string]any{"functionDeclarations": decls})
		}
		gTools = append(gTools, serverTools...)
		if len(gTools) > 0 {
			body["tools"] = gTools
		}
		for k, v := range cfg.Body {
			if k != "generationConfig" {
				body[k] = v
			}
		}
		raw, err := json.Marshal(body)
		return geminiEndpoint(cfg.BaseURL, cfg.Model), headers, raw, err

	case "responses":
		input := make([]any, 0, len(messages))
		for _, m := range messages {
			parts := make([]any, 0, len(m.Parts))
			for _, p := range modelParts(m.Parts) {
				if p.Type == "text" {
					typ := "input_text"
					if m.Role == "assistant" {
						typ = "output_text"
					}
					parts = append(parts, map[string]any{"type": typ, "text": p.Text})
				} else {
					parts = append(parts, map[string]any{
						"type":      "input_image",
						"image_url": fmt.Sprintf("data:%s;base64,%s", p.Mime, p.Data),
					})
				}
			}
			input = append(input, map[string]any{"role": m.Role, "content": parts})
		}
		body := map[string]any{
			"model":        cfg.Model,
			"stream":       false,
			"store":        false,
			"instructions": system,
			"input":        input,
		}
		if cfg.MaxTokens > 0 {
			body["max_output_tokens"] = cfg.MaxTokens
		}
		var allTools []any
		for _, t := range tools {
			allTools = append(allTools, map[string]any{
				"type":        "function",
				"name":        t.Name,
				"description": t.Description,
				"parameters":  t.Parameters,
			})
		}
		allTools = append(allTools, serverTools...)
		if len(allTools) > 0 {
			body["tools"] = allTools
		}
		raw, err := mergeBody(body)
		return joinEndpoint(cfg.BaseURL, "/responses"), headers, raw, err

	default: // openai
		msgs := make([]any, 0, len(messages)+1)
		msgs = append(msgs, map[string]any{"role": "system", "content": system})
		for _, m := range messages {
			msgs = append(msgs, map[string]any{"role": m.Role, "content": openAIContent(m.Parts)})
		}
		body := map[string]any{
			"model":    cfg.Model,
			"stream":   false,
			"messages": msgs,
		}
		if cfg.MaxTokens > 0 {
			body["max_tokens"] = cfg.MaxTokens
		}
		var allTools []any
		for _, t := range tools {
			allTools = append(allTools, map[string]any{
				"type": "function",
				"function": map[string]any{
					"name":        t.Name,
					"description": t.Description,
					"parameters":  t.Parameters,
				},
			})
		}
		allTools = append(allTools, serverTools...)
		if len(allTools) > 0 {
			body["tools"] = allTools
		}
		raw, err := mergeBody(body)
		return joinEndpoint(cfg.BaseURL, "/chat/completions"), headers, raw, err
	}
}

func doRequestWithRetry(ctx context.Context, proxyURL, method, targetURL string, headers http.Header, body []byte, timeoutSec int) (int, http.Header, []byte, error) {
	if timeoutSec <= 0 {
		timeoutSec = 60
	}
	deadline := time.Now().Add(time.Duration(timeoutSec) * time.Second)

	execOnce := func(left time.Duration) (int, http.Header, []byte, error) {
		rctx, cancel := context.WithTimeout(ctx, left)
		defer cancel()
		var bodyReader io.Reader
		if len(body) > 0 {
			bodyReader = bytes.NewReader(body)
		}
		req, err := http.NewRequestWithContext(rctx, method, targetURL, bodyReader)
		if err != nil {
			return 0, nil, nil, err
		}
		for k, vals := range headers {
			for _, v := range vals {
				req.Header.Add(k, v)
			}
		}
		resp, err := newHTTPClient(proxyURL, left).Do(req)
		if err != nil {
			return 0, nil, nil, err
		}
		defer resp.Body.Close()
		raw, rerr := io.ReadAll(io.LimitReader(resp.Body, 16*1024*1024))
		if rerr != nil {
			return resp.StatusCode, resp.Header, nil, rerr
		}
		return resp.StatusCode, resp.Header, raw, nil
	}

	status, respHeader, raw, err := execOnce(time.Until(deadline))
	if err != nil {
		left := time.Until(deadline)
		if reDropped.MatchString(err.Error()) && left >= minRetrySeconds*time.Second {
			return execOnce(left)
		}
		return 0, nil, nil, err
	}
	if status == http.StatusServiceUnavailable {
		left := time.Until(deadline)
		if left >= minRetrySeconds*time.Second {
			select {
			case <-ctx.Done():
				return status, respHeader, raw, nil
			case <-time.After(1 * time.Second):
			}
			return execOnce(time.Until(deadline))
		}
	}
	return status, respHeader, raw, nil
}

func extractErrorMessage(body []byte) string {
	s := strings.TrimSpace(string(body))
	var m map[string]any
	if err := json.Unmarshal(body, &m); err == nil {
		var errVal any
		if v, ok := m["error"]; ok && v != nil {
			errVal = v
		} else if v, ok := m["message"]; ok && v != nil {
			errVal = v
		} else if v, ok := m["detail"]; ok && v != nil {
			errVal = v
		}
		switch x := errVal.(type) {
		case string:
			s = x
		case map[string]any:
			if msg, ok := x["message"].(string); ok && msg != "" {
				s = msg
			} else if b, err := json.Marshal(x); err == nil {
				s = string(b)
			}
		}
	}
	s = strings.Join(strings.Fields(s), " ")
	if s == "" {
		return "（没有内容）"
	}
	return truncateRunes(s, 200)
}

// StripThinking 去掉回答开头的 <think>...</think> 推理标签。
func StripThinking(text string) string {
	rest := text
	for {
		loc := reThinkOpen.FindStringSubmatchIndex(rest)
		if loc == nil {
			break
		}
		tag := strings.ToLower(rest[loc[2]:loc[3]])
		closeTag := "</" + tag + ">"
		lower := strings.ToLower(rest)
		endIdx := strings.Index(lower[loc[1]:], closeTag)
		if endIdx < 0 {
			break
		}
		rest = strings.TrimLeft(rest[loc[1]+endIdx+len(closeTag):], " \t\r\n")
	}
	return rest
}

func parseToolArgs(raw any) map[string]any {
	switch x := raw.(type) {
	case map[string]any:
		return x
	case string:
		var m map[string]any
		if err := json.Unmarshal([]byte(x), &m); err == nil && m != nil {
			return m
		}
	}
	return map[string]any{}
}

// ExtractAnnotations 从各家响应中统一提取网址引用卡片。
func ExtractAnnotations(obj map[string]any, out []Annotation, seen map[string]bool) []Annotation {
	if seen == nil {
		seen = map[string]bool{}
	}
	push := func(item any) {
		if len(out) >= maxCitations {
			return
		}
		var u, title string
		switch x := item.(type) {
		case string:
			u = strings.TrimSpace(x)
		case map[string]any:
			cite := x
			if inner, ok := x["url_citation"].(map[string]any); ok {
				cite = inner
			}
			if s, ok := cite["url"].(string); ok {
				u = strings.TrimSpace(s)
			}
			if t, ok := cite["title"].(string); ok {
				title = strings.Join(strings.Fields(t), " ")
			}
		}
		if !reHTTPURL.MatchString(u) || seen[u] {
			return
		}
		seen[u] = true
		if title == "" {
			title = u
		}
		out = append(out, Annotation{
			Type:        "url_citation",
			URLCitation: URLCitation{Index: len(out), Title: title, URL: u},
		})
	}
	collect := func(v any) {
		if list, ok := v.([]any); ok {
			for _, item := range list {
				push(item)
			}
		}
	}
	collectOutput := func(v any) {
		list, ok := v.([]any)
		if !ok {
			return
		}
		for _, item := range list {
			if im, ok := item.(map[string]any); ok {
				if content, ok := im["content"].([]any); ok {
					for _, part := range content {
						if pm, ok := part.(map[string]any); ok {
							collect(pm["annotations"])
						}
					}
				}
			}
		}
	}

	if choices, ok := obj["choices"].([]any); ok && len(choices) > 0 {
		if c0, ok := choices[0].(map[string]any); ok {
			if msg, ok := c0["message"].(map[string]any); ok {
				collect(msg["annotations"])
			}
			if delta, ok := c0["delta"].(map[string]any); ok {
				collect(delta["annotations"])
			}
		}
	}
	collectOutput(obj["output"])
	if obj["type"] == "response.output_text.annotation.added" {
		push(obj["annotation"])
	}
	if obj["type"] == "response.completed" {
		if resp, ok := obj["response"].(map[string]any); ok {
			collectOutput(resp["output"])
		}
	}
	if content, ok := obj["content"].([]any); ok {
		for _, block := range content {
			if bm, ok := block.(map[string]any); ok {
				collect(bm["citations"])
				if bm["type"] == "web_search_tool_result" {
					collect(bm["content"])
				}
			}
		}
	}
	if obj["type"] == "content_block_delta" {
		if delta, ok := obj["delta"].(map[string]any); ok && delta["type"] == "citations_delta" {
			push(delta["citation"])
		}
	}
	if cands, ok := obj["candidates"].([]any); ok && len(cands) > 0 {
		if c0, ok := cands[0].(map[string]any); ok {
			if gm, ok := c0["groundingMetadata"].(map[string]any); ok {
				if chunks, ok := gm["groundingChunks"].([]any); ok {
					for _, ch := range chunks {
						if cm, ok := ch.(map[string]any); ok {
							if web, ok := cm["web"].(map[string]any); ok {
								push(map[string]any{"url": web["uri"], "title": web["title"]})
							}
						}
					}
				}
			}
		}
	}
	collect(obj["citations"])
	return out
}

func extractAnswer(obj map[string]any) (ModelReply, error) {
	if obj["type"] == "error" || obj["error"] != nil {
		raw, _ := json.Marshal(obj)
		return ModelReply{}, &UpstreamError{Message: "上游报错：" + extractErrorMessage(raw)}
	}
	// Gemini 原生
	if _, hasCands := obj["candidates"].([]any); hasCands || obj["promptFeedback"] != nil {
		var text strings.Builder
		var calls []ToolCall
		var finishReason string
		if cands, ok := obj["candidates"].([]any); ok && len(cands) > 0 {
			if c0, ok := cands[0].(map[string]any); ok {
				finishReason, _ = c0["finishReason"].(string)
				if content, ok := c0["content"].(map[string]any); ok {
					if parts, ok := content["parts"].([]any); ok {
						for _, rp := range parts {
							pm, ok := rp.(map[string]any)
							if !ok {
								continue
							}
							if thought, _ := pm["thought"].(bool); thought {
								continue
							}
							if t, ok := pm["text"].(string); ok {
								text.WriteString(t)
							}
							if fc, ok := pm["functionCall"].(map[string]any); ok {
								name, _ := fc["name"].(string)
								calls = append(calls, ToolCall{Name: name, Arguments: parseToolArgs(fc["args"])})
							}
						}
					}
				}
			}
		}
		if text.Len() == 0 && len(calls) == 0 {
			if pf, ok := obj["promptFeedback"].(map[string]any); ok {
				if br, ok := pf["blockReason"].(string); ok && br != "" {
					return ModelReply{}, &UpstreamError{Message: fmt.Sprintf("上游拦截了这条请求（%s）。", br)}
				}
			}
			if finishReason != "" && finishReason != "STOP" && finishReason != "MAX_TOKENS" {
				return ModelReply{}, &UpstreamError{Message: fmt.Sprintf("上游没有返回内容（%s）。", finishReason)}
			}
		}
		return ModelReply{Text: text.String(), ToolCalls: calls}, nil
	}

	// OpenAI Responses 流式分片 / 完整响应
	if typ, ok := obj["type"].(string); ok {
		if typ == "response.output_text.delta" {
			d, _ := obj["delta"].(string)
			return ModelReply{Text: d}, nil
		}
		if typ == "response.failed" {
			raw, _ := json.Marshal(obj["response"])
			return ModelReply{}, &UpstreamError{Message: "上游报错：" + extractErrorMessage(raw)}
		}
	}
	if output, ok := obj["output"].([]any); ok {
		var text, refusal strings.Builder
		var calls []ToolCall
		for _, item := range output {
			im, ok := item.(map[string]any)
			if !ok {
				continue
			}
			switch im["type"] {
			case "message":
				switch c := im["content"].(type) {
				case string:
					text.WriteString(c)
				case []any:
					for _, rp := range c {
						pm, ok := rp.(map[string]any)
						if !ok {
							continue
						}
						if pm["type"] == "output_text" || pm["type"] == "text" {
							if s, ok := pm["text"].(string); ok {
								text.WriteString(s)
							}
						} else if pm["type"] == "refusal" {
							if s, ok := pm["refusal"].(string); ok {
								refusal.WriteString(s)
							}
						}
					}
				}
			case "function_call":
				name, _ := im["name"].(string)
				calls = append(calls, ToolCall{Name: name, Arguments: parseToolArgs(im["arguments"])})
			}
		}
		finalText := text.String()
		if finalText == "" {
			finalText = refusal.String()
		}
		if finalText == "" {
			if ot, ok := obj["output_text"].(string); ok {
				finalText = ot
			}
		}
		return ModelReply{Text: finalText, ToolCalls: calls}, nil
	}
	if typ, ok := obj["type"].(string); ok && strings.HasPrefix(typ, "response.") {
		return ModelReply{}, nil
	}

	// Anthropic Messages
	if obj["type"] == "content_block_delta" {
		if delta, ok := obj["delta"].(map[string]any); ok && delta["type"] == "text_delta" {
			t, _ := delta["text"].(string)
			return ModelReply{Text: t}, nil
		}
		return ModelReply{}, nil
	}
	if content, ok := obj["content"].([]any); ok {
		var text strings.Builder
		var calls []ToolCall
		for _, block := range content {
			bm, ok := block.(map[string]any)
			if !ok {
				continue
			}
			switch bm["type"] {
			case "text":
				if t, ok := bm["text"].(string); ok {
					text.WriteString(t)
				}
			case "tool_use":
				name, _ := bm["name"].(string)
				calls = append(calls, ToolCall{Name: name, Arguments: parseToolArgs(bm["input"])})
			}
		}
		return ModelReply{Text: text.String(), ToolCalls: calls}, nil
	}

	// OpenAI Chat Completions
	if choices, ok := obj["choices"].([]any); ok && len(choices) > 0 {
		if c0, ok := choices[0].(map[string]any); ok {
			var text strings.Builder
			var calls []ToolCall
			if msg, ok := c0["message"].(map[string]any); ok {
				switch c := msg["content"].(type) {
				case string:
					text.WriteString(c)
				case []any:
					for _, rp := range c {
						if pm, ok := rp.(map[string]any); ok {
							if s, ok := pm["text"].(string); ok {
								text.WriteString(s)
							}
						}
					}
				}
				if text.Len() == 0 {
					if r, ok := msg["refusal"].(string); ok {
						text.WriteString(r)
					}
				}
				if tcs, ok := msg["tool_calls"].([]any); ok {
					for _, rawTC := range tcs {
						if tc, ok := rawTC.(map[string]any); ok {
							if fn, ok := tc["function"].(map[string]any); ok {
								name, _ := fn["name"].(string)
								calls = append(calls, ToolCall{Name: name, Arguments: parseToolArgs(fn["arguments"])})
							}
						}
					}
				}
			} else if delta, ok := c0["delta"].(map[string]any); ok {
				if s, ok := delta["content"].(string); ok {
					text.WriteString(s)
				}
			}
			return ModelReply{Text: text.String(), ToolCalls: calls}, nil
		}
	}
	return ModelReply{}, nil
}

// ParseLLMResponse 解析模型返回的 HTTP 响应（支持 JSON 与 SSE 兜底）。
func ParseLLMResponse(status int, body []byte, contentType string) (ModelReply, error) {
	if status < 200 || status >= 300 {
		return ModelReply{}, &UpstreamError{
			Message: fmt.Sprintf("上游返回 %d：%s", status, extractErrorMessage(body)),
			Status:  status,
		}
	}
	if reSSEStart.Match(body) {
		var text strings.Builder
		var anns []Annotation
		seen := map[string]bool{}
		for _, line := range strings.Split(strings.ReplaceAll(string(body), "\r\n", "\n"), "\n") {
			if !strings.HasPrefix(line, "data:") {
				continue
			}
			data := strings.TrimSpace(strings.TrimPrefix(line, "data:"))
			if data == "" || data == "[DONE]" {
				continue
			}
			var chunk map[string]any
			if err := json.Unmarshal([]byte(data), &chunk); err != nil {
				continue
			}
			anns = ExtractAnnotations(chunk, anns, seen)
			r, err := extractAnswer(chunk)
			if err != nil {
				return ModelReply{}, err
			}
			text.WriteString(r.Text)
		}
		return ModelReply{Text: StripThinking(text.String()), Annotations: anns}, nil
	}

	var obj map[string]any
	if err := json.Unmarshal(body, &obj); err != nil {
		if strings.TrimSpace(string(body)) == "" {
			return ModelReply{}, &UpstreamError{
				Message: fmt.Sprintf("上游返回 %d，但内容是空的（%s）。", status, contentType),
				Status:  status,
			}
		}
		return ModelReply{}, &UpstreamError{
			Message: "上游返回的不是 JSON：" + extractErrorMessage(body),
			Status:  status,
		}
	}
	reply, err := extractAnswer(obj)
	if err != nil {
		return ModelReply{}, err
	}
	reply.Text = StripThinking(reply.Text)
	reply.Annotations = ExtractAnnotations(obj, nil, nil)
	return reply, nil
}

// CallModel 调用一次模型服务。
func CallModel(ctx context.Context, cfg ResolvedConfig, system string, messages []Message, tools []ToolDef, serverTools []any, timeoutSec int) (ModelReply, error) {
	fullSystem := system + "\n\n" + DescribeNow(time.Now())
	targetURL, headers, reqBody, err := BuildLLMRequest(cfg, fullSystem, messages, tools, serverTools)
	if err != nil {
		return ModelReply{}, &UpstreamError{Message: "构造模型请求失败：" + err.Error()}
	}
	status, respHeader, raw, err := doRequestWithRetry(ctx, cfg.ProxyURL, http.MethodPost, targetURL, headers, reqBody, timeoutSec)
	if err != nil {
		return ModelReply{}, &UpstreamError{Message: "连不上模型服务：" + err.Error()}
	}
	return ParseLLMResponse(status, raw, respHeader.Get("Content-Type"))
}

// AskModel 带工具降级重试的模型调用（联网+画图 -> 仅画图 -> 纯对话）。
func AskModel(ctx context.Context, cfg ResolvedConfig, system string, messages []Message, tools []ToolDef, serverTools []any, deadline time.Time) (ModelReply, error) {
	type step struct {
		tools       []ToolDef
		serverTools []any
	}
	steps := []step{{tools: tools, serverTools: serverTools}}
	if len(tools) > 0 && len(serverTools) > 0 {
		steps = append(steps, step{tools: tools})
	}
	if len(tools) > 0 || len(serverTools) > 0 {
		steps = append(steps, step{})
	}
	for i, s := range steps {
		left := int(time.Until(deadline).Seconds())
		if left < 1 {
			left = 1
		}
		reply, err := CallModel(ctx, cfg, system, messages, s.tools, s.serverTools, left)
		if err == nil {
			return reply, nil
		}
		if i == len(steps)-1 || !isToolsRejected(err) || int(time.Until(deadline).Seconds()) < minLeftSeconds {
			return ModelReply{}, err
		}
	}
	return ModelReply{}, &UpstreamError{Message: "模型调用失败"}
}
