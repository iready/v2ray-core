package mitmctl

import (
	"net/http"
	"net/url"
	"time"
)

// Flow 表示一次完整或进行中的 HTTP/HTTPS 请求响应捕获记录。
type Flow struct {
	ID        string
	Request   *FlowRequest
	Response  *FlowResponse
	StartTime time.Time
}

// FlowRequest 表示捕获到的 HTTP 请求。
type FlowRequest struct {
	Method string
	URL    *url.URL
	Proto  string
	Header http.Header
	Body   []byte
}

// FlowResponse 表示捕获或 Mock 生成的 HTTP 响应。
type FlowResponse struct {
	StatusCode int
	Header     http.Header
	Body       []byte
}
