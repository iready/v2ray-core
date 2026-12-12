package mitmctl

import (
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/v2fly/v2ray-core/v5/main/z/rvstore"
)

// RewriteAddon 实现请求拦截、Mock、头重写与文本替身。
type RewriteAddon struct {
	mu         sync.RWMutex
	rules      []rvstore.MitmRewriteRule
	store      *FlowStore
	onShortCut func(*Flow)
}

func NewRewriteAddon(rules []rvstore.MitmRewriteRule, store *FlowStore, onShortCut func(*Flow)) *RewriteAddon {
	return &RewriteAddon{
		rules:      append([]rvstore.MitmRewriteRule(nil), rules...),
		store:      store,
		onShortCut: onShortCut,
	}
}

func (a *RewriteAddon) SetRules(rules []rvstore.MitmRewriteRule) {
	a.mu.Lock()
	a.rules = append([]rvstore.MitmRewriteRule(nil), rules...)
	a.mu.Unlock()
}

func (a *RewriteAddon) snapshotRules() []rvstore.MitmRewriteRule {
	a.mu.RLock()
	defer a.mu.RUnlock()
	return append([]rvstore.MitmRewriteRule(nil), a.rules...)
}

func ruleLabel(rule rvstore.MitmRewriteRule) string {
	note := strings.TrimSpace(rule.Note)
	act := strings.ToLower(strings.TrimSpace(rule.Action))
	if note != "" {
		return fmt.Sprintf("%s:%s", act, note)
	}
	if rule.ID != "" {
		return fmt.Sprintf("%s:%s", act, rule.ID)
	}
	return act
}

func matchRewriteRule(req *FlowRequest, rule rvstore.MitmRewriteRule) bool {
	if !rule.Enabled || req == nil || req.URL == nil {
		return false
	}
	if m := strings.TrimSpace(rule.Method); m != "" && !strings.EqualFold(req.Method, m) {
		return false
	}
	if h := strings.TrimSpace(rule.Host); h != "" {
		targetHost := req.URL.Host
		if targetHost == "" {
			targetHost = req.Header.Get("Host")
		}
		if !matchHost(targetHost, []string{h}) {
			return false
		}
	}
	if p := strings.TrimSpace(rule.Path); p != "" {
		reqPath := req.URL.EscapedPath()
		if reqPath == "" {
			reqPath = "/"
		}
		if !pathMatch(reqPath, p) {
			return false
		}
	}
	return true
}

func applyHeaderOps(hdr http.Header, setHeaders map[string]string, removeHeaders []string) http.Header {
	if hdr == nil {
		hdr = make(http.Header)
	}
	for _, k := range removeHeaders {
		k = strings.TrimSpace(k)
		if k != "" {
			hdr.Del(k)
		}
	}
	for k, v := range setHeaders {
		k = strings.TrimSpace(k)
		if k != "" {
			hdr.Set(k, v)
		}
	}
	return hdr
}

func applyRewriteDelay(delayMs int) {
	if delayMs <= 0 {
		return
	}
	if delayMs > 30000 {
		delayMs = 30000
	}
	time.Sleep(time.Duration(delayMs) * time.Millisecond)
}

func (a *RewriteAddon) recordHit(f *Flow, rule rvstore.MitmRewriteRule) {
	if a.store != nil && f != nil {
		a.store.AddMatchedRule(f.ID, ruleLabel(rule))
	}
}

func (a *RewriteAddon) Requestheaders(f *Flow) {
	if f == nil || f.Request == nil {
		return
	}
	rules := a.snapshotRules()
	for _, rule := range rules {
		if !matchRewriteRule(f.Request, rule) {
			continue
		}
		act := strings.ToLower(strings.TrimSpace(rule.Action))
		switch act {
		case "block":
			a.recordHit(f, rule)
			applyRewriteDelay(rule.DelayMs)
			status := rule.StatusCode
			if status <= 0 {
				status = http.StatusForbidden
			}
			body := rule.ReplaceBody
			if body == "" {
				body = "Blocked by Rocket MITM"
			}
			hdr := applyHeaderOps(http.Header{
				"Content-Type":     {"text/plain; charset=utf-8"},
				"X-Rocket-Blocked": {"1"},
			}, rule.SetHeaders, rule.RemoveHeaders)
			hdr.Set("Content-Length", fmt.Sprintf("%d", len(body)))
			f.Response = &FlowResponse{
				StatusCode: status,
				Header:     hdr,
				Body:       []byte(body),
			}
			if a.onShortCut != nil {
				a.onShortCut(f)
			}
			return
		case "mock":
			a.recordHit(f, rule)
			applyRewriteDelay(rule.DelayMs)
			status := rule.StatusCode
			if status <= 0 {
				status = http.StatusOK
			}
			hdr := applyHeaderOps(http.Header{
				"X-Rocket-Mocked": {"1"},
			}, rule.SetHeaders, rule.RemoveHeaders)
			if hdr.Get("Content-Type") == "" {
				hdr.Set("Content-Type", "application/json; charset=utf-8")
			}
			hdr.Set("Content-Length", fmt.Sprintf("%d", len(rule.ReplaceBody)))
			f.Response = &FlowResponse{
				StatusCode: status,
				Header:     hdr,
				Body:       []byte(rule.ReplaceBody),
			}
			if a.onShortCut != nil {
				a.onShortCut(f)
			}
			return
		case "modify_request":
			a.recordHit(f, rule)
			applyRewriteDelay(rule.DelayMs)
			f.Request.Header = applyHeaderOps(f.Request.Header, rule.SetHeaders, rule.RemoveHeaders)
			if host := f.Request.Header.Get("Host"); host != "" && f.Request.URL != nil {
				f.Request.URL.Host = host
			}
		}
	}
}

func rewriteBodyBytes(hdr http.Header, orig []byte, rule rvstore.MitmRewriteRule) ([]byte, bool) {
	if rule.ReplaceBody == "" && rule.FindText == "" {
		return orig, false
	}
	var updated []byte
	if rule.ReplaceBody != "" {
		updated = []byte(rule.ReplaceBody)
	} else {
		enc := headerGet(hdr, "Content-Encoding")
		plain := decodeContentEncoding(enc, orig)
		replaced := strings.ReplaceAll(string(plain), rule.FindText, rule.ReplaceText)
		updated = []byte(replaced)
	}
	if hdr != nil {
		hdr.Del("Content-Encoding")
		hdr.Set("Content-Length", fmt.Sprintf("%d", len(updated)))
	}
	return updated, true
}

func (a *RewriteAddon) Request(f *Flow) {
	if f == nil || f.Request == nil {
		return
	}
	rules := a.snapshotRules()
	for _, rule := range rules {
		if !matchRewriteRule(f.Request, rule) {
			continue
		}
		if strings.ToLower(strings.TrimSpace(rule.Action)) != "modify_request" {
			continue
		}
		a.recordHit(f, rule)
		if updated, ok := rewriteBodyBytes(f.Request.Header, f.Request.Body, rule); ok {
			f.Request.Body = updated
		}
	}
}

func (a *RewriteAddon) Response(f *Flow) {
	if f == nil || f.Request == nil || f.Response == nil {
		return
	}
	rules := a.snapshotRules()
	for _, rule := range rules {
		if !matchRewriteRule(f.Request, rule) {
			continue
		}
		if strings.ToLower(strings.TrimSpace(rule.Action)) != "modify_response" {
			continue
		}
		a.recordHit(f, rule)
		applyRewriteDelay(rule.DelayMs)
		if rule.StatusCode > 0 {
			f.Response.StatusCode = rule.StatusCode
		}
		f.Response.Header = applyHeaderOps(f.Response.Header, rule.SetHeaders, rule.RemoveHeaders)
		if updated, ok := rewriteBodyBytes(f.Response.Header, f.Response.Body, rule); ok {
			f.Response.Body = updated
		}
	}
}

// URLHostname safely extracts host without port when Request.URL is checked.
func urlHostname(u *url.URL) string {
	if u == nil {
		return ""
	}
	return u.Hostname()
}
