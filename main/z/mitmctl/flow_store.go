package mitmctl

import (
	"fmt"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
)

const (
	defaultFlowCap = 2000
	maxBodyStore   = 1024 * 1024
	maxBodyPreview = 16 * 1024
)

// FlowSummary 列表项。
type FlowSummary struct {
	ID           string   `json:"id"`
	Method       string   `json:"method"`
	URL          string   `json:"url"`
	Host         string   `json:"host"`
	Protocol     string   `json:"protocol,omitempty"`
	OutboundTag  string   `json:"outbound_tag,omitempty"`
	ContentType  string   `json:"content_type,omitempty"`
	StatusCode   int      `json:"status_code,omitempty"`
	ReqSize      int      `json:"req_size"`
	RespSize     int      `json:"resp_size"`
	DurationMs   int64    `json:"duration_ms,omitempty"`
	StartedAt    string   `json:"started_at"`
	Error        string   `json:"error,omitempty"`
	TLSFailed    bool     `json:"tls_failed,omitempty"`
	MatchedRules []string `json:"matched_rules,omitempty"`
	Replayed     bool     `json:"replayed,omitempty"`
}

// FlowDetail 详情（含头与 body）。
type FlowDetail struct {
	FlowSummary
	ReqHeaders      map[string][]string `json:"req_headers,omitempty"`
	RespHeaders     map[string][]string `json:"resp_headers,omitempty"`
	ReqBody         string              `json:"req_body,omitempty"`
	RespBody        string              `json:"resp_body,omitempty"`
	ReqBodyTrunc    bool                `json:"req_body_truncated,omitempty"`
	RespBodyTrunc   bool                `json:"resp_body_truncated,omitempty"`
	ReqContentType  string              `json:"req_content_type,omitempty"`
	RespContentType string              `json:"resp_content_type,omitempty"`
	ReqEncoding     string              `json:"req_encoding,omitempty"`
	RespEncoding    string              `json:"resp_encoding,omitempty"`
	ReqCharset      string              `json:"req_charset,omitempty"`
	RespCharset     string              `json:"resp_charset,omitempty"`
	ReqBinary       bool                `json:"req_binary,omitempty"`
	RespBinary      bool                `json:"resp_binary,omitempty"`
}

// FlowFilter 服务端筛选条件。
type FlowFilter struct {
	Q             string
	Host          string
	Path          string
	Method        string
	Status        string // 支持精确状态码如 200 或通配类如 2xx/4xx/5xx
	OutboundTag   string
	ContentType   string
	MinDurationMs int64
	OnlyMatched   bool
	Limit         int
	Offset        int
}

// FlowSnapshot 用于 HAR 导出与 Reporter 上报的只读快照。
type FlowSnapshot struct {
	Summary         FlowSummary
	ReqHeaders      map[string][]string
	RespHeaders     map[string][]string
	ReqBody         []byte
	RespBody        []byte
	ReqContentType  string
	RespContentType string
}

type storedFlow struct {
	sum             FlowSummary
	reqHdr          map[string][]string
	respHdr         map[string][]string
	reqBody         []byte
	respBody        []byte
	reqTrunc        bool
	respTrunc       bool
	reqContentType  string
	respContentType string
	reqEncoding     string
	respEncoding    string
}

// FlowStore 环形缓冲，供 localadmin 内嵌流量页与 MCP/API 使用。
type FlowStore struct {
	mu           sync.RWMutex
	cap          int
	seq          []string
	head         int
	n            int
	byID         map[string]*storedFlow
	matchedRules map[string][]string // flowID -> matched rule labels
	outboundTags map[string]string   // flowID -> v2fly outbound tag
}

func NewFlowStore(cap int) *FlowStore {
	if cap <= 0 {
		cap = defaultFlowCap
	}
	return &FlowStore{
		cap:          cap,
		seq:          make([]string, cap),
		byID:         make(map[string]*storedFlow, cap),
		matchedRules: make(map[string][]string, 64),
		outboundTags: make(map[string]string, 64),
	}
}

func (s *FlowStore) Len() int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.n
}

func (s *FlowStore) Clear() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.head = 0
	s.n = 0
	clear(s.seq)
	s.byID = make(map[string]*storedFlow, s.cap)
	s.matchedRules = make(map[string][]string, 64)
	s.outboundTags = make(map[string]string, 64)
}

func (s *FlowStore) SetOutboundTag(flowID, tag string) {
	tag = strings.TrimSpace(tag)
	if flowID == "" || tag == "" {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.outboundTags[flowID] = tag
	if f := s.byID[flowID]; f != nil {
		f.sum.OutboundTag = tag
	}
}

func (s *FlowStore) AddMatchedRule(flowID, label string) {
	label = strings.TrimSpace(label)
	if flowID == "" || label == "" {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	cur := s.matchedRules[flowID]
	for _, existing := range cur {
		if existing == label {
			return
		}
	}
	s.matchedRules[flowID] = append(cur, label)
	if f := s.byID[flowID]; f != nil {
		f.sum.MatchedRules = append([]string(nil), s.matchedRules[flowID]...)
	}
}

func (s *FlowStore) getMatchedRulesLocked(flowID string) []string {
	rules := s.matchedRules[flowID]
	if len(rules) == 0 {
		return nil
	}
	return append([]string(nil), rules...)
}

func (s *FlowStore) List() []FlowSummary {
	flows, _, _ := s.Filter(FlowFilter{Limit: s.cap})
	return flows
}

func (s *FlowStore) Filter(f FlowFilter) (flows []FlowSummary, total int, filtered int) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	total = s.n
	limit := f.Limit
	if limit <= 0 {
		limit = 200
	}
	if limit > s.cap {
		limit = s.cap
	}
	offset := f.Offset
	if offset < 0 {
		offset = 0
	}

	matched := make([]FlowSummary, 0, min(s.n, limit))
	for i := s.n - 1; i >= 0; i-- {
		id := s.seq[(s.head+i)%s.cap]
		item := s.byID[id]
		if item == nil {
			continue
		}
		if !matchFlowFilter(item, f) {
			continue
		}
		filtered++
		if filtered <= offset {
			continue
		}
		if len(matched) < limit {
			sum := item.sum
			if len(item.sum.MatchedRules) > 0 {
				sum.MatchedRules = append([]string(nil), item.sum.MatchedRules...)
			}
			matched = append(matched, sum)
		}
	}
	return matched, total, filtered
}

func (s *FlowStore) Snapshots(f FlowFilter) []FlowSnapshot {
	s.mu.RLock()
	defer s.mu.RUnlock()
	limit := f.Limit
	if limit <= 0 || limit > s.cap {
		limit = s.cap
	}
	out := make([]FlowSnapshot, 0, min(s.n, limit))
	for i := s.n - 1; i >= 0; i-- {
		id := s.seq[(s.head+i)%s.cap]
		item := s.byID[id]
		if item == nil || !matchFlowFilter(item, f) {
			continue
		}
		out = append(out, FlowSnapshot{
			Summary:         item.sum,
			ReqHeaders:      cloneHeader(item.reqHdr),
			RespHeaders:     cloneHeader(item.respHdr),
			ReqBody:         append([]byte(nil), item.reqBody...),
			RespBody:        append([]byte(nil), item.respBody...),
			ReqContentType:  item.reqContentType,
			RespContentType: item.respContentType,
		})
		if len(out) >= limit {
			break
		}
	}
	return out
}

func matchFlowFilter(item *storedFlow, f FlowFilter) bool {
	sum := item.sum
	if m := strings.TrimSpace(f.Method); m != "" && !strings.EqualFold(sum.Method, m) {
		return false
	}
	if h := strings.ToLower(strings.TrimSpace(f.Host)); h != "" && !strings.Contains(strings.ToLower(sum.Host), h) {
		return false
	}
	if p := strings.ToLower(strings.TrimSpace(f.Path)); p != "" {
		pathPart := strings.ToLower(sum.URL)
		if u, err := url.Parse(sum.URL); err == nil {
			pathPart = strings.ToLower(u.RequestURI())
		}
		if !strings.Contains(pathPart, p) {
			return false
		}
	}
	if st := strings.ToLower(strings.TrimSpace(f.Status)); st != "" {
		if len(st) == 3 && strings.HasSuffix(st, "xx") {
			prefix := st[0] - '0'
			if sum.StatusCode/100 != int(prefix) {
				return false
			}
		} else if code, err := strconv.Atoi(st); err == nil {
			if sum.StatusCode != code {
				return false
			}
		}
	}
	if ot := strings.TrimSpace(f.OutboundTag); ot != "" && !strings.EqualFold(sum.OutboundTag, ot) {
		return false
	}
	if ct := strings.ToLower(strings.TrimSpace(f.ContentType)); ct != "" {
		if !strings.Contains(strings.ToLower(sum.ContentType), ct) &&
			!strings.Contains(strings.ToLower(item.reqContentType), ct) {
			return false
		}
	}
	if f.MinDurationMs > 0 && sum.DurationMs < f.MinDurationMs {
		return false
	}
	if f.OnlyMatched && len(sum.MatchedRules) == 0 {
		return false
	}
	if q := strings.ToLower(strings.TrimSpace(f.Q)); q != "" {
		hit := strings.Contains(strings.ToLower(sum.URL), q) ||
			strings.Contains(strings.ToLower(sum.Host), q) ||
			strings.Contains(strings.ToLower(sum.Method), q) ||
			strings.Contains(strings.ToLower(sum.Error), q) ||
			strings.Contains(strings.ToLower(sum.ContentType), q)
		if !hit && len(item.reqBody) > 0 {
			txt, _, isBin, _ := decodeBodyText(item.reqContentType, item.reqBody, 8192)
			if !isBin && strings.Contains(strings.ToLower(txt), q) {
				hit = true
			}
		}
		if !hit && len(item.respBody) > 0 {
			txt, _, isBin, _ := decodeBodyText(item.respContentType, item.respBody, 8192)
			if !isBin && strings.Contains(strings.ToLower(txt), q) {
				hit = true
			}
		}
		if !hit {
			return false
		}
	}
	return true
}

func (s *FlowStore) Get(id string) (FlowDetail, bool) {
	return s.GetWithOptions(id, false)
}

func (s *FlowStore) GetWithOptions(id string, full bool) (FlowDetail, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	f, ok := s.byID[id]
	if !ok || f == nil {
		return FlowDetail{}, false
	}
	maxView := maxBodyPreview
	if full {
		maxView = maxBodyStore
	}
	reqText, reqCS, reqBin, reqViewTrunc := decodeBodyText(f.reqContentType, f.reqBody, maxView)
	respText, respCS, respBin, respViewTrunc := decodeBodyText(f.respContentType, f.respBody, maxView)

	d := FlowDetail{
		FlowSummary:     f.sum,
		ReqHeaders:      cloneHeader(f.reqHdr),
		RespHeaders:     cloneHeader(f.respHdr),
		ReqBody:         reqText,
		RespBody:        respText,
		ReqBodyTrunc:    f.reqTrunc || reqViewTrunc,
		RespBodyTrunc:   f.respTrunc || respViewTrunc,
		ReqContentType:  f.reqContentType,
		RespContentType: f.respContentType,
		ReqEncoding:     f.reqEncoding,
		RespEncoding:    f.respEncoding,
		ReqCharset:      reqCS,
		RespCharset:     respCS,
		ReqBinary:       reqBin,
		RespBinary:      respBin,
	}
	return d, true
}

func (s *FlowStore) RawBody(id, side string) (body []byte, contentType string, ok bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	f, exists := s.byID[id]
	if !exists || f == nil {
		return nil, "", false
	}
	if strings.EqualFold(side, "req") || strings.EqualFold(side, "request") {
		return append([]byte(nil), f.reqBody...), f.reqContentType, true
	}
	return append([]byte(nil), f.respBody...), f.respContentType, true
}

func (s *FlowStore) upsert(f *storedFlow) {
	s.mu.Lock()
	defer s.mu.Unlock()
	id := f.sum.ID
	if len(f.sum.MatchedRules) == 0 {
		if rules := s.getMatchedRulesLocked(id); len(rules) > 0 {
			f.sum.MatchedRules = rules
		}
	}
	if f.sum.OutboundTag == "" {
		if ot := s.outboundTags[id]; ot != "" {
			f.sum.OutboundTag = ot
		}
	}
	if _, exists := s.byID[id]; !exists {
		if s.n >= s.cap {
			old := s.seq[s.head]
			s.head = (s.head + 1) % s.cap
			s.n--
			delete(s.byID, old)
			delete(s.matchedRules, old)
			delete(s.outboundTags, old)
		}
		s.seq[(s.head+s.n)%s.cap] = id
		s.n++
	}
	s.byID[id] = f
}

func (s *FlowStore) RecordExternal(f *storedFlow) {
	if s == nil || f == nil {
		return
	}
	s.upsert(f)
}

// RecordTLSFailure 记录客户端侧 TLS 握手失败（如未信任 CA 或 SSL Pinning 拒收伪造证书），便于前端一键加入透传。
func (s *FlowStore) RecordTLSFailure(tag, host string, port uint16, errMsg string) string {
	if s == nil {
		return ""
	}
	cleanHost := strings.TrimSpace(host)
	if cleanHost == "" {
		cleanHost = "unknown"
	}
	displayHost := cleanHost
	if port != 0 && port != 443 && !strings.Contains(displayHost, ":") {
		displayHost = fmt.Sprintf("%s:%d", cleanHost, port)
	}
	id := uuid.NewString()
	s.upsert(&storedFlow{
		sum: FlowSummary{
			ID:          id,
			Method:      "TLS",
			URL:         "https://" + displayHost,
			Host:        cleanHost,
			Protocol:    "TLS",
			OutboundTag: strings.TrimSpace(tag),
			StartedAt:   time.Now().UTC().Format(time.RFC3339Nano),
			Error:       errMsg,
			TLSFailed:   true,
		},
	})
	return id
}

func clipBody(b []byte) (out []byte, trunc bool) {
	if len(b) <= maxBodyStore {
		return append([]byte(nil), b...), false
	}
	return append([]byte(nil), b[:maxBodyStore]...), true
}

// storeBodyForView 按 Content-Encoding 解压后再存，方便 UI 直接看 JSON/文本。
func storeBodyForView(hdr map[string][]string, raw []byte) (out []byte, trunc bool) {
	decoded := decodeContentEncoding(headerGet(hdr, "Content-Encoding"), raw)
	return clipBody(decoded)
}

func cloneHeader(h map[string][]string) map[string][]string {
	if h == nil {
		return nil
	}
	out := make(map[string][]string, len(h))
	for k, vals := range h {
		out[k] = append([]string(nil), vals...)
	}
	return out
}

// RecorderAddon 把 flow 写入 FlowStore。
type RecorderAddon struct {
	store *FlowStore
}

func NewRecorderAddon(store *FlowStore) *RecorderAddon {
	return &RecorderAddon{store: store}
}

func buildStoredFromRequest(f *Flow, matched []string) *storedFlow {
	hdr := cloneHeader(f.Request.Header)
	reqBody, trunc := storeBodyForView(hdr, f.Request.Body)
	host := ""
	urlStr := ""
	proto := ""
	if f.Request.URL != nil {
		urlStr = f.Request.URL.String()
		host = f.Request.URL.Host
		proto = strings.ToLower(f.Request.URL.Scheme)
	}
	if host == "" {
		host = headerGet(hdr, "Host")
	}
	ct := headerGet(hdr, "Content-Type")
	enc := headerGet(hdr, "Content-Encoding")
	started := f.StartTime
	if started.IsZero() {
		started = time.Now()
	}
	return &storedFlow{
		sum: FlowSummary{
			ID:           f.ID,
			Method:       f.Request.Method,
			URL:          urlStr,
			Host:         host,
			Protocol:     proto,
			ReqSize:      len(f.Request.Body),
			StartedAt:    started.UTC().Format(time.RFC3339Nano),
			MatchedRules: matched,
		},
		reqHdr:         hdr,
		reqBody:        reqBody,
		reqTrunc:       trunc,
		reqContentType: ct,
		reqEncoding:    enc,
	}
}

func (a *RecorderAddon) Request(f *Flow) {
	if a.store == nil || f == nil || f.Request == nil {
		return
	}
	a.store.upsert(buildStoredFromRequest(f, nil))
}

func (a *RecorderAddon) Response(f *Flow) {
	if a.store == nil || f == nil || f.Request == nil {
		return
	}
	id := f.ID
	a.store.mu.RLock()
	cur := a.store.byID[id]
	matched := a.store.getMatchedRulesLocked(id)
	a.store.mu.RUnlock()

	var cp storedFlow
	if cur == nil {
		cp = *buildStoredFromRequest(f, matched)
	} else {
		cp = *cur
		if len(matched) > 0 {
			cp.sum.MatchedRules = matched
		}
	}
	if f.Response != nil {
		cp.sum.StatusCode = f.Response.StatusCode
		cp.sum.RespSize = len(f.Response.Body)
		cp.respHdr = cloneHeader(f.Response.Header)
		cp.respContentType = headerGet(cp.respHdr, "Content-Type")
		cp.respEncoding = headerGet(cp.respHdr, "Content-Encoding")
		if cp.respContentType != "" {
			cp.sum.ContentType = strings.TrimSpace(strings.Split(cp.respContentType, ";")[0])
		}
		body, trunc := storeBodyForView(cp.respHdr, f.Response.Body)
		cp.respBody = body
		cp.respTrunc = trunc
	}
	if !f.StartTime.IsZero() {
		cp.sum.DurationMs = time.Since(f.StartTime).Milliseconds()
	}
	a.store.upsert(&cp)
}

func (a *RecorderAddon) RequestError(f *Flow, err error) {
	if a.store == nil || f == nil || f.Request == nil || err == nil {
		return
	}
	id := f.ID
	a.store.mu.RLock()
	cur := a.store.byID[id]
	matched := a.store.getMatchedRulesLocked(id)
	a.store.mu.RUnlock()

	var cp storedFlow
	if cur == nil {
		cp = *buildStoredFromRequest(f, matched)
	} else {
		cp = *cur
	}
	cp.sum.Error = fmt.Sprintf("%v", err)
	if !f.StartTime.IsZero() {
		cp.sum.DurationMs = time.Since(f.StartTime).Milliseconds()
	}
	a.store.upsert(&cp)
}
