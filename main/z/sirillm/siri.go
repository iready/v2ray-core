package sirillm

import (
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"
)

const (
	SiriModelID       = "qwenapp-apple-tqa"
	SiriImageModelID  = "zaodian"
	SiriVisionModelID = "qwenapp-apple-vqa-siri"

	ImageNotice = "[图片：当前模型不支持识图，看不到图片内容]"
	ImageGone   = "[图片：之前发送过一张图片，现在没有保留]"
)

// Part 内部消息片段：text | image | image_ref。
type Part struct {
	Type string `json:"type"`           // "text" | "image" | "image_ref"
	Text string `json:"text,omitempty"` // type == "text"
	Mime string `json:"mime,omitempty"` // type == "image" | "image_ref"
	Data string `json:"data,omitempty"` // type == "image" (base64)
	ID   string `json:"id,omitempty"`   // type == "image_ref"
}

// Message 内部对话消息。
type Message struct {
	Role  string `json:"role"` // "user" | "assistant"
	Parts []Part `json:"parts"`
}

// Annotation Siri 联网引用卡片。
type Annotation struct {
	Type        string      `json:"type"`
	URLCitation URLCitation `json:"url_citation"`
}

type URLCitation struct {
	Index int    `json:"index"`
	Title string `json:"title"`
	URL   string `json:"url"`
}

// SessionMeta 响应所属的会话信息。
type SessionMeta struct {
	ID      string
	Resumed bool
}

var (
	reWake      = regexp.MustCompile(`(?i)^\s*(?:嘿|hey|hi)\s*siri[,，、\s]*`)
	reRouteVerb = regexp.MustCompile(`(?i)^(?:帮我|帮忙|麻烦|请|替我|给我|你)?(?:去|来)?(?:问问|问一下|问下|问|请教|询问|告诉|让|叫|请|用|找|跟|对)\s*(?:通义千问|千问|Qwen)(?:大模型)?(?:一下|下|吧|呀|啊)?[,，、:：\s]*(?:帮我|给我|替我|来|去)?\s*`)
	reRouteName = regexp.MustCompile(`(?i)^(?:通义千问|千问|Qwen)(?:大模型)?(?:[,，、:：]\s*|(?:帮我|帮忙|给我|替我)\s*[,，、:：]?\s*)`)
	reDataURL   = regexp.MustCompile(`^data:([^;,]+);base64,([\s\S]*)$`)
	reSessionID = regexp.MustCompile(`/v1/sessions/([^/?#]+)/responses(?:[?#]|$)`)

	reComposeDivider = regexp.MustCompile("^\\s*[*_`>-]*@{3,}[*_`-]*\\s*$")
	reNumbering      = regexp.MustCompile(`^\d{1,2}\s*[.)、）．]\s*`)
	reMarkdown       = regexp.MustCompile("[*#>`_~-]+")
	reSentenceEnd    = regexp.MustCompile(`[。！？；.!?]`)
)

// CleanSpeech 去掉语音转写开头的「嘿 Siri」「问千问」等唤起语。
func CleanSpeech(text string) string {
	noWake := strings.TrimSpace(reWake.ReplaceAllString(text, ""))
	if loc := reRouteVerb.FindStringIndex(noWake); loc != nil {
		if rest := strings.TrimSpace(noWake[loc[1]:]); rest != "" {
			return rest
		}
	}
	if loc := reRouteName.FindStringIndex(noWake); loc != nil {
		if rest := strings.TrimSpace(noWake[loc[1]:]); rest != "" {
			return rest
		}
	}
	if noWake != "" {
		return noWake
	}
	return strings.TrimSpace(text)
}

// UnwrapReply 如果助手历史文本是我们之前返回的 JSON 外壳，还原出正文。
func UnwrapReply(text string) string {
	trimmed := strings.TrimSpace(text)
	if !strings.HasPrefix(trimmed, "{") {
		return text
	}
	var m map[string]any
	if err := json.Unmarshal([]byte(trimmed), &m); err != nil {
		return text
	}
	if body, ok := m["body"].(string); ok {
		if _, hasRef := m["refinements"].([]any); hasRef {
			return body
		}
	}
	if content, ok := m["content"].(string); ok {
		_, hasSug := m["suggestions"].([]any)
		_, hasSum := m["summary"].(string)
		if hasSug || hasSum {
			return content
		}
	}
	return text
}

// DetectedRequest 请求体模式检测结果。
type DetectedRequest struct {
	Mode       string // "chat" | "compose"
	ContentKey string // "content" | "body" | custom
	GroupID    string
}

// DetectRequest 判断是 Siri 对话还是写作工具「撰写」。
func DetectRequest(body map[string]any) DetectedRequest {
	var key string
	if rf, ok := body["response_format"].(map[string]any); ok {
		if js, ok := rf["json_schema"].(map[string]any); ok {
			if cp, ok := js["content_property"].(string); ok {
				key = cp
			}
		}
	}
	var group string
	if cfg, ok := body["configuration"].(map[string]any); ok {
		if g, ok := cfg["response_configuration_group_id"].(string); ok {
			group = g
		}
	}
	compose := reGroupCompose.MatchString(group) || (key != "" && key != "content")
	mode := "chat"
	contentKey := key
	if compose {
		mode = "compose"
		if contentKey == "" {
			contentKey = "body"
		}
	} else if contentKey == "" {
		contentKey = "content"
	}
	return DetectedRequest{Mode: mode, ContentKey: contentKey, GroupID: group}
}

// ParseSiriRequest 把千问协议的 input 数组解析成内部 Message 列表。
func ParseSiriRequest(body map[string]any, clean bool) []Message {
	rawInput, ok := body["input"].([]any)
	if !ok {
		return nil
	}
	var messages []Message
	for _, rawItem := range rawInput {
		item, ok := rawItem.(map[string]any)
		if !ok || item["type"] != "message" {
			continue
		}
		msgMap, ok := item["message"].(map[string]any)
		if !ok {
			continue
		}
		role, _ := msgMap["role"].(string)
		if role != "assistant" {
			role = "user"
		}
		var rawParts []any
		switch c := msgMap["content"].(type) {
		case string:
			rawParts = []any{map[string]any{"text": c}}
		case []any:
			rawParts = c
		}
		var parts []Part
		for _, rp := range rawParts {
			p, ok := rp.(map[string]any)
			if !ok {
				continue
			}
			if p["type"] == "image_url" {
				if imgObj, ok := p["image_url"].(map[string]any); ok {
					if u, ok := imgObj["url"].(string); ok {
						if m := reDataURL.FindStringSubmatch(u); m != nil {
							parts = append(parts, Part{Type: "image", Mime: m[1], Data: m[2]})
						}
					}
				}
				continue
			}
			if txt, ok := p["text"].(string); ok && strings.TrimSpace(txt) != "" {
				val := txt
				if role == "assistant" {
					val = UnwrapReply(txt)
				} else if clean {
					val = CleanSpeech(txt)
				}
				if strings.TrimSpace(val) != "" {
					parts = append(parts, Part{Type: "text", Text: val})
				}
			}
		}
		if len(parts) > 0 {
			messages = append(messages, Message{Role: role, Parts: parts})
		}
	}
	return messages
}

// StripImages 将消息里的图片替换为占位说明文字。
func StripImages(messages []Message, notice string) []Message {
	if notice == "" {
		notice = ImageNotice
	}
	out := make([]Message, len(messages))
	for i, m := range messages {
		parts := make([]Part, len(m.Parts))
		for j, p := range m.Parts {
			if p.Type == "image" {
				parts[j] = Part{Type: "text", Text: notice}
			} else {
				parts[j] = p
			}
		}
		out[i] = Message{Role: m.Role, Parts: parts}
	}
	return out
}

// SessionIDOf 从请求路径或完整 URL 中提取追问会话号。
func SessionIDOf(rawURL string) string {
	m := reSessionID.FindStringSubmatch(rawURL)
	if len(m) >= 2 {
		return m[1]
	}
	return ""
}

// NewSessionID 生成千问风格的会话号。
func NewSessionID() string {
	return "sess_" + uuid.NewString()
}

// UserText 取最后一条用户消息的第一行非图片文字。
func UserText(messages []Message) string {
	for i := len(messages) - 1; i >= 0; i-- {
		if messages[i].Role != "user" {
			continue
		}
		for _, p := range messages[i].Parts {
			if p.Type == "text" && !strings.HasPrefix(p.Text, "[图片：") {
				s := CleanSpeech(p.Text)
				if idx := strings.IndexByte(s, '\n'); idx >= 0 {
					s = s[:idx]
				}
				return strings.TrimSpace(s)
			}
		}
	}
	return ""
}

// DeriveSummary 取最后一条用户消息前 20 字作为 summary。
func DeriveSummary(messages []Message) string {
	t := UserText(messages)
	if t == "" {
		return "对话"
	}
	return truncateRunes(t, 20)
}

func truncateRunes(s string, max int) string {
	if utf8.RuneCountInString(s) <= max {
		return s
	}
	r := []rune(s)
	return string(r[:max])
}

// VisionSummary 从视觉智能回答中提取第一句作为标题。
func VisionSummary(text string) string {
	for _, line := range strings.Split(text, "\n") {
		cleaned := strings.TrimSpace(reMarkdown.ReplaceAllString(line, ""))
		if cleaned == "" {
			continue
		}
		first := cleaned
		if loc := reSentenceEnd.FindStringIndex(cleaned); loc != nil {
			first = strings.TrimSpace(cleaned[:loc[0]])
		}
		if first != "" {
			return truncateRunes(first, 20)
		}
	}
	return "视觉智能"
}

var (
	DefaultRefinements = []string{"改成更简短的版本", "换成更正式的语气", "换成更口语化的语气"}
	BlankRefinements   = []string{"", "", ""}
)

func cleanRefinement(line string) string {
	s := strings.TrimSpace(line)
	s = strings.TrimLeft(s, "-*>•·–—「“\"' \t")
	s = strings.TrimRight(s, "」”\"' ")
	s = strings.TrimSpace(reNumbering.ReplaceAllString(s, ""))
	return truncateRunes(s, 30)
}

// SplitCompose 将写作工具的模型输出拆成正文 + 3 条修改建议。
func SplitCompose(raw string) (string, []string) {
	lines := strings.Split(strings.ReplaceAll(strings.TrimSpace(raw), "\r\n", "\n"), "\n")
	at := -1
	for i := len(lines) - 1; i >= 0; i-- {
		if reComposeDivider.MatchString(lines[i]) {
			at = i
			break
		}
	}
	if at < 0 {
		refs := append([]string(nil), DefaultRefinements...)
		return strings.TrimSpace(strings.Join(lines, "\n")), refs
	}
	var refs []string
	seen := map[string]bool{}
	for _, l := range lines[at+1:] {
		c := cleanRefinement(l)
		if c != "" && !seen[c] {
			seen[c] = true
			refs = append(refs, c)
			if len(refs) == 3 {
				break
			}
		}
	}
	for _, fb := range DefaultRefinements {
		if len(refs) >= 3 {
			break
		}
		if !seen[fb] {
			seen[fb] = true
			refs = append(refs, fb)
		}
	}
	body := strings.TrimSpace(strings.Join(lines[:at], "\n"))
	return body, refs
}

// --- 千问 SSE 协议序列化 ---

const (
	evSessionCreated  = "session.created"
	evResponseCreated = "session.response.created"
	evChoiceAdded     = "session.response.choices[].added"
	evItemAdded       = "session.response.choices[].items[].added"
	evContentAdded    = "session.response.choices[].items[].message.content[].added"
	evDelta           = "session.response.choices[].items[].message.content[].text.value.delta"
	evValueDone       = "session.response.choices[].items[].message.content[].text.value.done"
	evAnnotationAdded = "session.response.choices[].items[].message.content[].text.annotations[].added"
	evContentDone     = "session.response.choices[].items[].message.content[].done"
	evItemDone        = "session.response.choices[].items[].done"
	evChoiceCompleted = "session.response.choices[].completed"
	evChoiceDone      = "session.response.choices[].done"
	evResponseDone    = "session.response.done"
	evImgInProgress   = "session.response.choices[].items[].image_generator_call.in_progress"
	evImgPrompt       = "session.response.choices[].items[].image_generator_call.prompt.done"
	evImgGenerating   = "session.response.choices[].items[].image_generator_call.generating"
	evImgAdded        = "session.response.choices[].items[].image_generator_call.images[].added"
	evImgCompleted    = "session.response.choices[].items[].image_generator_call.completed"
)

func sseFrame(name string, payload any) string {
	wrapper := map[string]any{
		name:   payload,
		"type": name,
	}
	raw, _ := json.Marshal(wrapper)
	return fmt.Sprintf("event: %s\ndata: %s\n\n", name, raw)
}

func jsonString(s string) string {
	b, _ := json.Marshal(s)
	return string(b)
}

func escapeJSONInner(s string) string {
	b, _ := json.Marshal(s)
	if len(b) >= 2 {
		return string(b[1 : len(b)-1])
	}
	return ""
}

func splitRunes(s string, chunkSize int) []string {
	if chunkSize <= 0 {
		chunkSize = 40
	}
	runes := []rune(s)
	if len(runes) == 0 {
		return nil
	}
	var out []string
	for i := 0; i < len(runes); i += chunkSize {
		end := i + chunkSize
		if end > len(runes) {
			end = len(runes)
		}
		out = append(out, string(runes[i:end]))
	}
	return out
}

func textContent(val string, annotations []Annotation) map[string]any {
	if annotations == nil {
		annotations = []Annotation{}
	}
	return map[string]any{
		"text": map[string]any{
			"annotations": annotations,
			"value":       val,
		},
		"type": "text",
	}
}

func messageItem(content []any) map[string]any {
	if content == nil {
		content = []any{}
	}
	return map[string]any{
		"type": "message",
		"message": map[string]any{
			"role":    "assistant",
			"content": content,
		},
	}
}

type sseEnvelope struct {
	sessionID   string
	resumed     bool
	responseID  string
	choiceID    string
	continueURL string
	createdAt   int64
}

func newSSEEnvelope(continueURL string, sess SessionMeta) sseEnvelope {
	sid := sess.ID
	if sid == "" {
		sid = NewSessionID()
	}
	return sseEnvelope{
		sessionID:   sid,
		resumed:     sess.Resumed,
		responseID:  "resp_" + strings.ReplaceAll(uuid.NewString(), "-", ""),
		choiceID:    "choice_" + uuid.NewString(),
		continueURL: continueURL,
		createdAt:   time.Now().Unix(),
	}
}

func (e sseEnvelope) opening() string {
	var sb strings.Builder
	if !e.resumed {
		sb.WriteString(sseFrame(evSessionCreated, map[string]any{
			"expires_at":     e.createdAt + 600,
			"expires_after":  map[string]any{"seconds": 600, "anchor": "last_active_at"},
			"last_active_at": e.createdAt,
			"created_at":     e.createdAt,
			"id":             e.sessionID,
			"object":         "session",
		}))
	}
	sb.WriteString(sseFrame(evResponseCreated, map[string]any{
		"notices":    []any{},
		"session_id": e.sessionID,
		"created_at": e.createdAt,
		"model":      SiriModelID,
		"id":         e.responseID,
		"choices":    []any{},
		"object":     "session.response",
	}))
	sb.WriteString(sseFrame(evChoiceAdded, map[string]any{
		"index": 0,
		"choice": map[string]any{
			"output":       []any{},
			"id":           e.choiceID,
			"continue_url": e.continueURL,
			"status":       "incomplete",
		},
	}))
	return sb.String()
}

func (e sseEnvelope) closing(output []any, model string) string {
	completed := map[string]any{
		"output":       output,
		"moderation":   []any{},
		"id":           e.choiceID,
		"continue_url": e.continueURL,
		"status":       "completed",
	}
	var sb strings.Builder
	sb.WriteString(sseFrame(evChoiceCompleted, map[string]any{"index": 0, "choice": completed}))
	sb.WriteString(sseFrame(evChoiceDone, map[string]any{"index": 0, "choice": completed}))
	sb.WriteString(sseFrame(evResponseDone, map[string]any{
		"notices":    []any{},
		"session_id": e.sessionID,
		"created_at": time.Now().Unix(),
		"model":      model,
		"id":         e.responseID,
		"choices":    []any{completed},
		"object":     "session.response",
	}))
	return sb.String()
}

// BuildSiriBody 生成 Siri 对话或视觉智能的完整 SSE 响应体。
func BuildSiriBody(answer, continueURL, summary, model string, sess SessionMeta, annotations []Annotation) string {
	if model == "" {
		model = SiriModelID
	}
	rest := fmt.Sprintf(`, "suggestions":["", "", ""], "summary": %s`, jsonString(summary))
	return buildJSONTextSSE(answer, continueURL, "content", rest, model, sess, annotations)
}

// BuildComposeBody 生成写作工具「撰写」的完整 SSE 响应体。
func BuildComposeBody(body string, refinements []string, continueURL, contentKey string, sess SessionMeta) string {
	if contentKey == "" {
		contentKey = "body"
	}
	if len(refinements) == 0 {
		refinements = BlankRefinements
	}
	encoded := make([]string, len(refinements))
	for i, r := range refinements {
		encoded[i] = jsonString(r)
	}
	rest := fmt.Sprintf(`, "refinements":[%s]`, strings.Join(encoded, ", "))
	return buildJSONTextSSE(body, continueURL, contentKey, rest, SiriModelID, sess, nil)
}

func buildJSONTextSSE(answer, continueURL, contentKey, rest, model string, sess SessionMeta, annotations []Annotation) string {
	env := newSSEEnvelope(continueURL, sess)
	head := fmt.Sprintf(`{%s:"`, jsonString(contentKey))
	var sb strings.Builder
	sb.WriteString(env.opening())
	sb.WriteString(sseFrame(evItemAdded, map[string]any{"choice_index": 0, "item": messageItem(nil), "index": 0}))
	sb.WriteString(sseFrame(evContentAdded, map[string]any{"item_index": 0, "choice_index": 0, "index": 0, "content": textContent("", nil)}))

	var full strings.Builder
	started := false
	emitDelta := func(frag string) {
		full.WriteString(frag)
		sb.WriteString(sseFrame(evDelta, map[string]any{
			"item_index":    0,
			"choice_index":  0,
			"content_index": 0,
			"delta":         frag,
		}))
	}

	for _, chunk := range splitRunes(answer, 40) {
		prefix := ""
		if !started {
			prefix = head
			started = true
		}
		emitDelta(prefix + escapeJSONInner(chunk))
	}
	tailPrefix := ""
	if !started {
		tailPrefix = head
	}
	emitDelta(tailPrefix + `"` + rest + `}`)

	fullStr := full.String()
	sb.WriteString(sseFrame(evValueDone, map[string]any{
		"item_index":    0,
		"choice_index":  0,
		"content_index": 0,
		"value":         fullStr,
	}))
	for idx, ann := range annotations {
		sb.WriteString(sseFrame(evAnnotationAdded, map[string]any{
			"annotation":    ann,
			"item_index":    0,
			"choice_index":  0,
			"content_index": 0,
			"index":         idx,
		}))
	}
	content := textContent(fullStr, annotations)
	msg := messageItem([]any{content})
	sb.WriteString(sseFrame(evContentDone, map[string]any{"item_index": 0, "choice_index": 0, "index": 0, "content": content}))
	sb.WriteString(sseFrame(evItemDone, map[string]any{"choice_index": 0, "item": msg, "index": 0}))
	sb.WriteString(env.closing([]any{msg}, model))
	return sb.String()
}

// BuildSiriImageBody 生成画图响应的完整 SSE 文本。
func BuildSiriImageBody(imageURL string, width, height int, prompt, caption, summary, continueURL string, sess SessionMeta) string {
	env := newSSEEnvelope(continueURL, sess)
	makeCall := func(status string, fields map[string]any) map[string]any {
		inner := map[string]any{"status": status}
		for k, v := range fields {
			inner[k] = v
		}
		return map[string]any{"type": "image_generator_call", "image_generator_call": inner}
	}
	finished := makeCall("completed", map[string]any{
		"tool_name": "image_generator",
		"images":    []any{map[string]any{"url": imageURL}},
		"prompt":    prompt,
	})
	imgContent := map[string]any{
		"type": "image_generator_image",
		"image_generator_image": map[string]any{
			"width":  width,
			"prompt": prompt,
			"url":    imageURL,
			"height": height,
		},
	}
	captionJSON, _ := json.Marshal(map[string]any{
		"content":     caption,
		"suggestions": []string{"", "", ""},
		"summary":     summary,
	})
	jsonStr := string(captionJSON)
	msg := messageItem([]any{imgContent, textContent(jsonStr, nil)})

	var sb strings.Builder
	sb.WriteString(env.opening())
	sb.WriteString(sseFrame(evItemAdded, map[string]any{"choice_index": 0, "item": makeCall("completed", map[string]any{"images": []any{}, "prompt": ""}), "index": 0}))
	sb.WriteString(sseFrame(evImgInProgress, map[string]any{"item_index": 0, "choice_index": 0, "item": makeCall("in_progress", map[string]any{"images": []any{}, "prompt": ""})}))
	sb.WriteString(sseFrame(evImgPrompt, map[string]any{"item_index": 0, "choice_index": 0, "prompt": prompt}))
	sb.WriteString(sseFrame(evImgGenerating, map[string]any{"item_index": 0, "choice_index": 0, "item": makeCall("generating", map[string]any{"images": []any{}, "prompt": prompt})}))
	sb.WriteString(sseFrame(evImgAdded, map[string]any{"item_index": 0, "image": map[string]any{"url": imageURL}, "choice_index": 0, "index": 0}))
	sb.WriteString(sseFrame(evImgCompleted, map[string]any{"item_index": 0, "choice_index": 0, "item": finished}))
	sb.WriteString(sseFrame(evItemDone, map[string]any{"choice_index": 0, "item": finished, "index": 0}))

	sb.WriteString(sseFrame(evItemAdded, map[string]any{"choice_index": 0, "item": messageItem(nil), "index": 1}))
	sb.WriteString(sseFrame(evContentAdded, map[string]any{"item_index": 1, "choice_index": 0, "index": 0, "content": imgContent}))
	sb.WriteString(sseFrame(evContentDone, map[string]any{"item_index": 1, "choice_index": 0, "index": 0, "content": imgContent}))
	sb.WriteString(sseFrame(evContentAdded, map[string]any{"item_index": 1, "choice_index": 0, "index": 1, "content": textContent("", nil)}))
	sb.WriteString(sseFrame(evDelta, map[string]any{"item_index": 1, "choice_index": 0, "content_index": 1, "delta": jsonStr}))
	sb.WriteString(sseFrame(evValueDone, map[string]any{"item_index": 1, "choice_index": 0, "content_index": 1, "value": jsonStr}))
	sb.WriteString(sseFrame(evContentDone, map[string]any{"item_index": 1, "choice_index": 0, "index": 1, "content": textContent(jsonStr, nil)}))
	sb.WriteString(sseFrame(evItemDone, map[string]any{"choice_index": 0, "item": msg, "index": 1}))
	sb.WriteString(env.closing([]any{finished, msg}, SiriImageModelID))
	return sb.String()
}
