package mitmctl

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/google/uuid"
)

// ReplayRequest 重放或构造请求的入参。
type ReplayRequest struct {
	FlowID     string              `json:"flow_id,omitempty"`
	Method     string              `json:"method,omitempty"`
	URL        string              `json:"url,omitempty"`
	Headers    map[string][]string `json:"headers,omitempty"`
	Body       *string             `json:"body,omitempty"`
	TimeoutSec int                 `json:"timeout_sec,omitempty"`
}

// Replay 执行一次请求重放/自构造发送，并将结果记入 FlowStore（Replayed=true）。
func (m *Manager) Replay(ctx context.Context, req ReplayRequest) (FlowDetail, error) {
	flows := m.Flows()
	method := strings.ToUpper(strings.TrimSpace(req.Method))
	rawURL := strings.TrimSpace(req.URL)
	hdr := cloneHeader(req.Headers)
	var bodyBytes []byte
	hasBody := req.Body != nil
	if req.Body != nil {
		bodyBytes = []byte(*req.Body)
	}

	if req.FlowID != "" {
		orig, ok := flows.GetWithOptions(req.FlowID, true)
		if !ok {
			return FlowDetail{}, fmt.Errorf("未找到原始抓包记录 %s", req.FlowID)
		}
		if method == "" {
			method = orig.Method
		}
		if rawURL == "" {
			rawURL = orig.URL
		}
		if hdr == nil {
			hdr = cloneHeader(orig.ReqHeaders)
		}
		if !hasBody {
			if rawReq, _, okRaw := flows.RawBody(req.FlowID, "req"); okRaw {
				bodyBytes = rawReq
			}
		}
	}

	if method == "" {
		method = http.MethodGet
	}
	u, err := url.Parse(rawURL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return FlowDetail{}, fmt.Errorf("无效的目标 URL：%q", rawURL)
	}

	timeoutSec := req.TimeoutSec
	if timeoutSec <= 0 {
		timeoutSec = 30
	} else if timeoutSec > 60 {
		timeoutSec = 60
	}

	profile := m.Profile()
	tr := &http.Transport{
		TLSClientConfig: &tls.Config{InsecureSkipVerify: profile.SslInsecure},
	}
	client := &http.Client{
		Transport: tr,
		Timeout:   time.Duration(timeoutSec) * time.Second,
	}
	defer tr.CloseIdleConnections()

	var bodyReader io.Reader
	if len(bodyBytes) > 0 {
		bodyReader = strings.NewReader(string(bodyBytes))
	}
	httpReq, err := http.NewRequestWithContext(ctx, method, u.String(), bodyReader)
	if err != nil {
		return FlowDetail{}, fmt.Errorf("构造请求失败：%w", err)
	}
	for k, vals := range hdr {
		kl := strings.ToLower(strings.TrimSpace(k))
		if kl == "" || kl == "content-length" || kl == "host" || kl == "connection" || kl == "transfer-encoding" {
			continue
		}
		for _, v := range vals {
			httpReq.Header.Add(k, v)
		}
	}
	httpReq.Header.Set("X-Rocket-Replay", "1")

	started := time.Now()
	resp, err := client.Do(httpReq)
	durMs := time.Since(started).Milliseconds()

	id := uuid.NewString()
	reqCT := headerGet(httpReq.Header, "Content-Type")
	stored := &storedFlow{
		sum: FlowSummary{
			ID:         id,
			Method:     method,
			URL:        u.String(),
			Host:       u.Host,
			Protocol:   strings.ToLower(u.Scheme),
			ReqSize:    len(bodyBytes),
			DurationMs: durMs,
			StartedAt:  started.UTC().Format(time.RFC3339Nano),
			Replayed:   true,
		},
		reqHdr:         cloneHeader(httpReq.Header),
		reqBody:        append([]byte(nil), bodyBytes...),
		reqContentType: reqCT,
	}

	if err != nil {
		stored.sum.Error = err.Error()
		flows.RecordExternal(stored)
		detail, _ := flows.GetWithOptions(id, true)
		return detail, fmt.Errorf("重放请求失败：%w", err)
	}
	defer resp.Body.Close()

	rawResp, rerr := io.ReadAll(io.LimitReader(resp.Body, 2*1024*1024+1))
	if rerr != nil {
		stored.sum.StatusCode = resp.StatusCode
		stored.sum.Error = rerr.Error()
		stored.respHdr = cloneHeader(resp.Header)
		flows.RecordExternal(stored)
		detail, _ := flows.GetWithOptions(id, true)
		return detail, fmt.Errorf("读取重放响应失败：%w", rerr)
	}

	stored.sum.StatusCode = resp.StatusCode
	stored.sum.RespSize = len(rawResp)
	stored.respHdr = cloneHeader(resp.Header)
	stored.respContentType = headerGet(stored.respHdr, "Content-Type")
	stored.respEncoding = headerGet(stored.respHdr, "Content-Encoding")
	if stored.respContentType != "" {
		stored.sum.ContentType = strings.TrimSpace(strings.Split(stored.respContentType, ";")[0])
	}
	stored.respBody, stored.respTrunc = storeBodyForView(stored.respHdr, rawResp)

	flows.RecordExternal(stored)
	detail, _ := flows.GetWithOptions(id, true)
	return detail, nil
}
