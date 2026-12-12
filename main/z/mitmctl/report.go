package mitmctl

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/v2fly/v2ray-core/v5/main/z/rvstore"
)

// ReportStats 上报运行统计。
type ReportStats struct {
	Enabled   bool   `json:"enabled"`
	Endpoint  string `json:"endpoint,omitempty"`
	Sent      uint64 `json:"sent"`
	Failed    uint64 `json:"failed"`
	Dropped   uint64 `json:"dropped"`
	LastError string `json:"last_error,omitempty"`
}

type reportPayload struct {
	ID           string              `json:"id"`
	Tag          string              `json:"tag,omitempty"`
	Method       string              `json:"method"`
	URL          string              `json:"url"`
	Host         string              `json:"host"`
	Protocol     string              `json:"protocol,omitempty"`
	StatusCode   int                 `json:"status_code,omitempty"`
	DurationMs   int64               `json:"duration_ms,omitempty"`
	StartedAt    string              `json:"started_at"`
	Error        string              `json:"error,omitempty"`
	MatchedRules []string            `json:"matched_rules,omitempty"`
	ReqHeaders   map[string][]string `json:"req_headers,omitempty"`
	RespHeaders  map[string][]string `json:"resp_headers,omitempty"`
	ReqBody      string              `json:"req_body,omitempty"`
	RespBody     string              `json:"resp_body,omitempty"`
}

// ReportAddon 将捕获流量异步 POST 到自定义接收端（如本地测试台/Graylog webhook）。
type ReportAddon struct {
	cfg          rvstore.MitmReportConfig
	store        *FlowStore
	endpointHost string
	client       *http.Client
	ch           chan reportPayload
	stopOnce     sync.Once
	done         chan struct{}

	sent    atomic.Uint64
	failed  atomic.Uint64
	dropped atomic.Uint64
	errMu   sync.RWMutex
	lastErr string
}

func NewReportAddon(cfg rvstore.MitmReportConfig, store *FlowStore) *ReportAddon {
	ep := strings.TrimSpace(cfg.Endpoint)
	epHost := ""
	if u, err := url.Parse(ep); err == nil {
		epHost = strings.ToLower(u.Host)
	}
	a := &ReportAddon{
		cfg:          cfg,
		store:        store,
		endpointHost: epHost,
		client:       &http.Client{Timeout: 5 * time.Second},
		ch:           make(chan reportPayload, 256),
		done:         make(chan struct{}),
	}
	if cfg.Enabled && ep != "" {
		go a.worker()
	} else {
		close(a.done)
	}
	return a
}

func (a *ReportAddon) Close() error {
	a.stopOnce.Do(func() {
		close(a.ch)
	})
	<-a.done
	return nil
}

func (a *ReportAddon) Stats() ReportStats {
	a.errMu.RLock()
	le := a.lastErr
	a.errMu.RUnlock()
	return ReportStats{
		Enabled:   a.cfg.Enabled && strings.TrimSpace(a.cfg.Endpoint) != "",
		Endpoint:  strings.TrimSpace(a.cfg.Endpoint),
		Sent:      a.sent.Load(),
		Failed:    a.failed.Load(),
		Dropped:   a.dropped.Load(),
		LastError: le,
	}
}

func (a *ReportAddon) setLastErr(msg string) {
	a.errMu.Lock()
	a.lastErr = msg
	a.errMu.Unlock()
}

func (a *ReportAddon) worker() {
	defer close(a.done)
	for p := range a.ch {
		raw, err := json.Marshal(p)
		if err != nil {
			a.failed.Add(1)
			a.setLastErr(err.Error())
			continue
		}
		req, err := http.NewRequest(http.MethodPost, strings.TrimSpace(a.cfg.Endpoint), bytes.NewReader(raw))
		if err != nil {
			a.failed.Add(1)
			a.setLastErr(err.Error())
			continue
		}
		req.Header.Set("Content-Type", "application/json; charset=utf-8")
		if tag := strings.TrimSpace(a.cfg.Tag); tag != "" {
			req.Header.Set("X-Rocket-Reporter-Tag", tag)
		}
		if sec := strings.TrimSpace(a.cfg.Secret); sec != "" {
			req.Header.Set("X-Rocket-Reporter-Secret", sec)
		}
		resp, err := a.client.Do(req)
		if err != nil {
			a.failed.Add(1)
			a.setLastErr(err.Error())
			continue
		}
		_ = resp.Body.Close()
		if resp.StatusCode >= 400 {
			a.failed.Add(1)
			a.setLastErr(fmt.Sprintf("HTTP %d", resp.StatusCode))
			continue
		}
		a.sent.Add(1)
	}
}

func (a *ReportAddon) EnqueueFlow(f *Flow) {
	if a == nil || !a.cfg.Enabled || strings.TrimSpace(a.cfg.Endpoint) == "" || f == nil || f.Request == nil {
		return
	}
	host := ""
	urlStr := ""
	proto := ""
	if f.Request.URL != nil {
		urlStr = f.Request.URL.String()
		host = f.Request.URL.Host
		proto = strings.ToLower(f.Request.URL.Scheme)
	}
	if host == "" {
		host = f.Request.Header.Get("Host")
	}
	// 防自循环：不回传上报端自身请求
	if a.endpointHost != "" && strings.EqualFold(strings.ToLower(host), a.endpointHost) {
		return
	}
	if len(a.cfg.Hosts) > 0 && !matchHost(host, a.cfg.Hosts) {
		return
	}

	id := f.ID
	var matched []string
	if a.store != nil {
		a.store.mu.RLock()
		matched = a.store.getMatchedRulesLocked(id)
		a.store.mu.RUnlock()
	}

	var status int
	var respHdr map[string][]string
	var respBodyStr, reqBodyStr string
	if f.Response != nil {
		status = f.Response.StatusCode
		respHdr = cloneHeader(f.Response.Header)
		if a.cfg.IncludeBody {
			decodedResp, _ := storeBodyForView(respHdr, f.Response.Body)
			respBodyStr, _, _, _ = decodeBodyText(headerGet(respHdr, "Content-Type"), decodedResp, maxBodyPreview)
		}
	}
	reqHdr := cloneHeader(f.Request.Header)
	if a.cfg.IncludeBody && len(f.Request.Body) > 0 {
		decodedReq, _ := storeBodyForView(reqHdr, f.Request.Body)
		reqBodyStr, _, _, _ = decodeBodyText(headerGet(reqHdr, "Content-Type"), decodedReq, maxBodyPreview)
	}

	var durMs int64
	if !f.StartTime.IsZero() {
		durMs = time.Since(f.StartTime).Milliseconds()
	}
	payload := reportPayload{
		ID:           id,
		Tag:          strings.TrimSpace(a.cfg.Tag),
		Method:       f.Request.Method,
		URL:          urlStr,
		Host:         host,
		Protocol:     proto,
		StatusCode:   status,
		DurationMs:   durMs,
		StartedAt:    f.StartTime.UTC().Format(time.RFC3339Nano),
		MatchedRules: matched,
		ReqHeaders:   reqHdr,
		RespHeaders:  respHdr,
		ReqBody:      reqBodyStr,
		RespBody:     respBodyStr,
	}

	select {
	case a.ch <- payload:
	default:
		a.dropped.Add(1)
	}
}

func (a *ReportAddon) Response(f *Flow) {
	a.EnqueueFlow(f)
}
