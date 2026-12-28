package mitmctl

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	stdlog "log"
	gonet "net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/google/uuid"
	gocert "github.com/lqqyt2423/go-mitmproxy/cert"
	v2net "github.com/v2fly/v2ray-core/v5/common/net"
	"github.com/v2fly/v2ray-core/v5/main/z/rvstore"
	"github.com/v2fly/v2ray-core/v5/main/z/sirillm"
)

const (
	egressMaxBodyBytes  = 5 * 1024 * 1024
	egressPeekTimeout   = 10 * time.Second
	egressKeepAliveIdle = 60 * time.Second
)

// EgressDialFunc 通过原 v2fly 出站拨号上游（type alias 以兼容 outbound.EgressTapFunc）。
type EgressDialFunc = func(ctx context.Context, target v2net.Destination) (gonet.Conn, error)

// EgressTapEngine 无端口透明出站抓包引擎：在出站派发边界拆解 HTTP / TLS 明文并复用 FlowStore / Rewrite / MapRemote / Report。
type EgressTapEngine struct {
	profile      rvstore.MitmProfile
	ca           gocert.CA
	flows        *FlowStore
	mapRemote    *MapRemoteAddon
	rewrite      *RewriteAddon
	recorder     *RecorderAddon
	reporter     *ReportAddon
	siriLLM      *sirillm.Engine
	reportHost   string
	tags         []string
	active       atomic.Bool
	count        atomic.Uint64
	engineCtx    context.Context
	engineCancel context.CancelFunc
	connMu       sync.Mutex
	conns        map[gonet.Conn]struct{}
}

func NewEgressTapEngine(
	profile rvstore.MitmProfile,
	ca gocert.CA,
	flows *FlowStore,
	mapRemote *MapRemoteAddon,
	rewrite *RewriteAddon,
	recorder *RecorderAddon,
	reporter *ReportAddon,
) *EgressTapEngine {
	epHost := ""
	if u, err := url.Parse(strings.TrimSpace(profile.Report.Endpoint)); err == nil {
		epHost = strings.ToLower(u.Hostname())
	}
	var tags []string
	seen := map[string]bool{}
	for _, raw := range profile.OutboundTags {
		t := strings.TrimSpace(raw)
		if t == "" {
			continue
		}
		lt := strings.ToLower(t)
		if seen[lt] {
			continue
		}
		seen[lt] = true
		tags = append(tags, t)
	}
	engineCtx, engineCancel := context.WithCancel(context.Background())
	eng := &EgressTapEngine{
		profile:      profile.Clone(),
		ca:           ca,
		flows:        flows,
		mapRemote:    mapRemote,
		rewrite:      rewrite,
		recorder:     recorder,
		reporter:     reporter,
		reportHost:   epHost,
		tags:         tags,
		engineCtx:    engineCtx,
		engineCancel: engineCancel,
		conns:        make(map[gonet.Conn]struct{}),
	}
	eng.active.Store(profile.Enabled && len(tags) > 0 && ca != nil)
	return eng
}

// SetSiriLLM 挂载内置 Siri 大模型透明接管引擎（可在通用 MITM 关闭时独立启用）。
func (e *EgressTapEngine) SetSiriLLM(eng *sirillm.Engine) {
	if e == nil {
		return
	}
	e.siriLLM = eng
	e.active.Store(((e.profile.Enabled && len(e.tags) > 0) || (eng != nil && eng.Enabled())) && e.ca != nil)
}

func (e *EgressTapEngine) Close() {
	if e == nil {
		return
	}
	e.active.Store(false)
	if e.engineCancel != nil {
		e.engineCancel()
	}
	e.connMu.Lock()
	snapshot := make([]gonet.Conn, 0, len(e.conns))
	for c := range e.conns {
		snapshot = append(snapshot, c)
	}
	clear(e.conns)
	e.connMu.Unlock()
	for _, c := range snapshot {
		_ = c.Close()
	}
}

func (e *EgressTapEngine) trackConn(c gonet.Conn) (untrack func(), ok bool) {
	if e == nil || c == nil {
		return func() {}, false
	}
	e.connMu.Lock()
	if !e.Active() {
		e.connMu.Unlock()
		_ = c.Close()
		return func() {}, false
	}
	if e.conns == nil {
		e.conns = make(map[gonet.Conn]struct{})
	}
	e.conns[c] = struct{}{}
	e.connMu.Unlock()
	return func() {
		e.connMu.Lock()
		delete(e.conns, c)
		e.connMu.Unlock()
	}, true
}

func (e *EgressTapEngine) bindConnContext(ctx context.Context) (context.Context, context.CancelFunc) {
	connCtx, cancel := context.WithCancel(ctx)
	if e.engineCtx != nil {
		stop := context.AfterFunc(e.engineCtx, cancel)
		return connCtx, func() {
			stop()
			cancel()
		}
	}
	return connCtx, cancel
}

func (e *EgressTapEngine) Active() bool {
	return e != nil && e.active.Load()
}

func (e *EgressTapEngine) TappedCount() uint64 {
	if e == nil {
		return 0
	}
	return e.count.Load()
}

func (e *EgressTapEngine) Tags() []string {
	if e == nil || len(e.tags) == 0 {
		return nil
	}
	return append([]string(nil), e.tags...)
}

// ShouldTap 按出站 tag 白名单 + 防环路 + SSL 过滤规则判定是否劫持当前 TCP 连接。
func (e *EgressTapEngine) ShouldTap(tag string, dest v2net.Destination) bool {
	if !e.Active() || dest.Network != v2net.Network_TCP || !dest.IsValid() {
		return false
	}

	host := ""
	if dest.Address.Family().IsIP() {
		ip := dest.Address.IP()
		if ip.IsLoopback() || ip.IsUnspecified() || ip.IsLinkLocalUnicast() {
			return false
		}
		host = ip.String()
	} else {
		host = dest.Address.Domain()
	}
	hostLower := strings.ToLower(strings.TrimSpace(host))
	if hostLower == "" || hostLower == "localhost" {
		return false
	}

	// Siri 大模型启用时，无视通用 MITM 的出站白名单与 SSL 过滤，直接接管三个千问相关域名。
	if e.siriLLM != nil && e.siriLLM.Enabled() && sirillm.IsSiriHost(hostLower) {
		return true
	}

	if !e.profile.Enabled {
		return false
	}
	tagMatched := false
	for _, t := range e.tags {
		if strings.EqualFold(t, strings.TrimSpace(tag)) {
			tagMatched = true
			break
		}
	}
	if !tagMatched {
		return false
	}
	if e.reportHost != "" && strings.EqualFold(hostLower, e.reportHost) {
		return false
	}
	if !ShouldInterceptHost(hostLower, e.profile) {
		return false
	}
	if len(e.profile.Hosts) > 0 && !matchHost(hostLower, e.profile.Hosts) {
		return false
	}
	return true
}

// Handle 劫持单条已命中出站规则的 TCP 连接（严格 TLS 探测 / TLS 内非 HTTP 自动透传 / HTTP/Upgrade 拆包 / 大流量零截断流式转发）。
func (e *EgressTapEngine) Handle(
	ctx context.Context,
	tag string,
	dest v2net.Destination,
	clientConn gonet.Conn,
	dialUpstream EgressDialFunc,
) error {
	if !e.Active() {
		return passthroughConn(ctx, clientConn, dest, dialUpstream)
	}
	untrackClient, ok := e.trackConn(clientConn)
	if !ok {
		return passthroughConn(ctx, clientConn, dest, dialUpstream)
	}
	defer untrackClient()
	defer clientConn.Close()

	connCtx, connCancel := e.bindConnContext(ctx)
	defer connCancel()

	dialTracked := func(dctx context.Context, target v2net.Destination) (gonet.Conn, error) {
		upConn, err := dialUpstream(dctx, target)
		if err != nil {
			return nil, err
		}
		if untrackUp, ok := e.trackConn(upConn); ok {
			return &trackedConn{Conn: upConn, untrack: untrackUp}, nil
		}
		return nil, netErrClosed()
	}

	br := bufio.NewReaderSize(clientConn, 16*1024)
	_ = clientConn.SetReadDeadline(time.Now().Add(egressPeekTimeout))
	_, err := br.Peek(1)
	_ = clientConn.SetReadDeadline(time.Time{})
	if err != nil {
		if errors.Is(err, io.EOF) {
			return nil
		}
		return err
	}

	pConn := &peekedConn{Conn: clientConn, r: br}

	var workConn gonet.Conn
	var workReader *bufio.Reader
	var scheme string
	var defaultHost string
	if dest.Address != nil {
		defaultHost = dest.Address.String()
		if dest.Port != 0 {
			defaultHost = joinHostPortIfNeeded(defaultHost, dest.Port, "https")
		}
	}

	switch {
	case isTLSClientHello(br):
		e.count.Add(1)
		var sniHost string
		tlsCfg := &tls.Config{
			NextProtos: []string{"http/1.1"},
			GetCertificate: func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
				cn := strings.TrimSpace(hello.ServerName)
				if cn == "" && dest.Address != nil {
					cn = dest.Address.String()
				}
				sniHost = cn
				if sirillm.IsSiriHost(cn) {
					stdlog.Printf("[siri-llm] tls ClientHello sni=%s protos=%v versions=%x", cn, hello.SupportedProtos, hello.SupportedVersions)
				}
				return e.ca.GetCert(cn)
			},
		}
		tlsSrv := tls.Server(pConn, tlsCfg)
		if err := tlsSrv.HandshakeContext(connCtx); err != nil {
			_ = tlsSrv.Close()
			failHost := sniHost
			if failHost == "" && dest.Address != nil {
				failHost = dest.Address.String()
			}
			if sirillm.IsSiriHost(failHost) {
				stdlog.Printf("[siri-llm] tls handshake failed host=%s err=%v", failHost, err)
			}
			if e.flows != nil {
				e.flows.RecordTLSFailure(tag, failHost, uint16(dest.Port), classifyTLSHandshakeError(err))
			}
			return fmt.Errorf("egress tap tls handshake (%s): %w", dest.String(), err)
		}
		defer tlsSrv.Close()
		scheme = "https"
		if sniHost != "" {
			defaultHost = joinHostPortIfNeeded(sniHost, dest.Port, "https")
		}
		workConn = tlsSrv
		workReader = bufio.NewReaderSize(tlsSrv, 16*1024)

		// 二次探测 TLS 解密后的内层协议：非 HTTP 明文（如 IM/MQTT/自定义二进制）直接透传给真上游 TLS。
		_ = tlsSrv.SetReadDeadline(time.Now().Add(egressPeekTimeout))
		_, ierr := workReader.Peek(1)
		_ = tlsSrv.SetReadDeadline(time.Time{})
		if ierr != nil {
			if errors.Is(ierr, io.EOF) {
				return nil
			}
			return ierr
		}
		if !isPlainHTTPPrefix(workReader) {
			upConn, derr := dialTracked(connCtx, dest)
			if derr != nil {
				return derr
			}
			serverName := sniHost
			if serverName == "" && dest.Address != nil && dest.Address.Family().IsDomain() {
				serverName = dest.Address.Domain()
			}
			upTLS := tls.Client(upConn, &tls.Config{
				ServerName:         serverName,
				InsecureSkipVerify: e.profile.SslInsecure,
			})
			if herr := upTLS.HandshakeContext(connCtx); herr != nil {
				_ = upTLS.Close()
				return herr
			}
			defer upTLS.Close()
			return pipeBidirectional(&peekedConn{Conn: workConn, r: workReader}, upTLS)
		}

	case isPlainHTTPPrefix(br):
		e.count.Add(1)
		scheme = "http"
		if dest.Address != nil {
			defaultHost = joinHostPortIfNeeded(dest.Address.String(), dest.Port, "http")
		}
		workConn = pConn
		workReader = br

	default:
		// 非 HTTP/标准 TLS 流量（如微信 MMTLS 0x16 0xf1 0x03、SSH/DB/自定义二进制协议）直接透传原出站
		return passthroughConn(connCtx, pConn, dest, dialTracked)
	}

	return e.serveHTTPLoop(connCtx, tag, scheme, defaultHost, dest, workConn, workReader, dialTracked)
}

func (e *EgressTapEngine) serveHTTPLoop(
	ctx context.Context,
	tag string,
	scheme string,
	defaultHost string,
	origDest v2net.Destination,
	clientConn gonet.Conn,
	br *bufio.Reader,
	dialUpstream EgressDialFunc,
) error {
	for {
		if !e.Active() || ctx.Err() != nil {
			return nil
		}
		_ = clientConn.SetReadDeadline(time.Now().Add(egressKeepAliveIdle))
		httpReq, err := http.ReadRequest(br)
		_ = clientConn.SetReadDeadline(time.Time{})
		if err != nil {
			return nil
		}

		host := strings.TrimSpace(httpReq.Host)
		if host == "" {
			host = defaultHost
		}
		reqURL := cloneURL(httpReq.URL)
		if reqURL.Scheme == "" {
			reqURL.Scheme = scheme
		}
		if reqURL.Host == "" {
			reqURL.Host = host
		}

		if isUpgradeRequest(httpReq) {
			return e.handleUpgradeTunnel(ctx, scheme, httpReq, reqURL, origDest, clientConn, br, dialUpstream)
		}

		isSiriRoute := e.siriLLM != nil && e.siriLLM.Enabled() && sirillm.MatchRoute(reqURL.Host, reqURL.Path) != sirillm.RouteNone
		streamReq := !isSiriRoute && (httpReq.ContentLength < 0 || httpReq.ContentLength > egressMaxBodyBytes)
		var reqBody []byte
		var reqPreview *limitedBuffer
		if !streamReq {
			var rerr error
			if isSiriRoute {
				reqBody, rerr = io.ReadAll(io.LimitReader(httpReq.Body, sirillm.MaxRequestBodyBytes))
			} else {
				reqBody, rerr = io.ReadAll(httpReq.Body)
			}
			_ = httpReq.Body.Close()
			if rerr != nil {
				return rerr
			}
		} else {
			reqPreview = newLimitedBuffer(maxBodyStore)
		}

		flow := &Flow{
			ID:        uuid.NewString(),
			StartTime: time.Now(),
			Request: &FlowRequest{
				Method: httpReq.Method,
				URL:    reqURL,
				Proto:  httpReq.Proto,
				Header: httpReq.Header.Clone(),
				Body:   reqBody,
			},
		}
		if e.flows != nil {
			e.flows.SetOutboundTag(flow.ID, tag)
		}

		if isSiriRoute {
			if siriResp, handled := e.siriLLM.HandleHTTP(ctx, httpReq.Method, reqURL, httpReq.Header, reqBody); handled && siriResp != nil {
				flow.Response = &FlowResponse{
					StatusCode: siriResp.StatusCode,
					Header:     siriResp.Header,
					Body:       siriResp.Body,
				}
				if e.recorder != nil {
					e.recorder.Request(flow)
					e.recorder.Response(flow)
				}
				if err := writeProxyHTTPResponse(clientConn, flow.Response, httpReq.ProtoMajor, httpReq.ProtoMinor, httpReq.Close); err != nil {
					return err
				}
				if httpReq.Close {
					return nil
				}
				continue
			}
		}

		if e.mapRemote != nil {
			e.mapRemote.Requestheaders(flow)
		}
		if e.rewrite != nil {
			e.rewrite.Requestheaders(flow)
		}
		if flow.Response != nil {
			_ = httpReq.Body.Close()
			if err := writeProxyHTTPResponse(clientConn, flow.Response, httpReq.ProtoMajor, httpReq.ProtoMinor, httpReq.Close); err != nil {
				return err
			}
			if httpReq.Close {
				return nil
			}
			continue
		}
		if !streamReq && e.rewrite != nil {
			e.rewrite.Request(flow)
		}
		if e.recorder != nil {
			e.recorder.Request(flow)
		}

		var upBody io.ReadCloser
		var upContentLen int64
		if streamReq {
			upBody = &teeReadCloser{
				r: io.TeeReader(httpReq.Body, reqPreview),
				c: httpReq.Body,
			}
			upContentLen = httpReq.ContentLength
		}

		targetDest, upstreamSNI := resolveTargetDest(flow.Request.URL, origDest)
		resp, streamed, derr := e.forwardUpstreamHTTP(
			ctx,
			flow,
			upBody,
			upContentLen,
			reqPreview,
			targetDest,
			upstreamSNI,
			clientConn,
			httpReq.ProtoMajor,
			httpReq.ProtoMinor,
			httpReq.Close,
			dialUpstream,
		)
		if streamReq {
			_ = httpReq.Body.Close()
			flow.Request.Body = reqPreview.Bytes()
			if e.recorder != nil && len(flow.Request.Body) > 0 {
				e.recorder.Request(flow)
			}
		}
		if derr != nil {
			if e.recorder != nil {
				e.recorder.RequestError(flow, derr)
			}
			if !streamed {
				errResp := &FlowResponse{
					StatusCode: http.StatusBadGateway,
					Header:     http.Header{"Content-Type": {"text/plain; charset=utf-8"}},
					Body:       []byte("Upstream error: " + derr.Error()),
				}
				_ = writeProxyHTTPResponse(clientConn, errResp, httpReq.ProtoMajor, httpReq.ProtoMinor, true)
			}
			return derr
		}

		flow.Response = resp
		if !streamed && e.rewrite != nil {
			e.rewrite.Response(flow)
		}
		if e.recorder != nil {
			e.recorder.Response(flow)
		}
		if e.reporter != nil {
			e.reporter.EnqueueFlow(flow)
		}

		if !streamed {
			if err := writeProxyHTTPResponse(clientConn, flow.Response, httpReq.ProtoMajor, httpReq.ProtoMinor, httpReq.Close); err != nil {
				return err
			}
		}
		if httpReq.Close || strings.EqualFold(flow.Response.Header.Get("Connection"), "close") {
			return nil
		}
	}
}

func (e *EgressTapEngine) handleUpgradeTunnel(
	ctx context.Context,
	scheme string,
	httpReq *http.Request,
	reqURL *url.URL,
	origDest v2net.Destination,
	clientConn gonet.Conn,
	br *bufio.Reader,
	dialUpstream EgressDialFunc,
) error {
	targetDest, upstreamSNI := resolveTargetDest(reqURL, origDest)
	upConn, err := dialUpstream(ctx, targetDest)
	if err != nil {
		return err
	}
	defer upConn.Close()

	if strings.EqualFold(scheme, "https") {
		upTLS := tls.Client(upConn, &tls.Config{
			ServerName:         upstreamSNI,
			InsecureSkipVerify: e.profile.SslInsecure,
		})
		if err := upTLS.HandshakeContext(ctx); err != nil {
			_ = upTLS.Close()
			return err
		}
		defer upTLS.Close()
		upConn = upTLS
	}
	if err := httpReq.Write(upConn); err != nil {
		return err
	}
	return pipeBidirectional(&peekedConn{Conn: clientConn, r: br}, upConn)
}

func (e *EgressTapEngine) forwardUpstreamHTTP(
	ctx context.Context,
	flow *Flow,
	streamReqBody io.ReadCloser,
	streamReqLen int64,
	reqPreview *limitedBuffer,
	targetDest v2net.Destination,
	upstreamSNI string,
	clientConn gonet.Conn,
	protoMajor int,
	protoMinor int,
	closeConn bool,
	dialUpstream EgressDialFunc,
) (flowResp *FlowResponse, alreadyWritten bool, err error) {
	tr := &http.Transport{
		DialContext: func(dctx context.Context, network, addr string) (gonet.Conn, error) {
			return dialUpstream(dctx, targetDest)
		},
		TLSClientConfig: &tls.Config{
			ServerName:         upstreamSNI,
			InsecureSkipVerify: e.profile.SslInsecure,
		},
		ResponseHeaderTimeout: 30 * time.Second,
		DisableCompression:    true,
	}
	defer tr.CloseIdleConnections()

	client := &http.Client{
		Transport: tr,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			// 将 30x 原始重定向返回给客户端，保证抓包真实性
			return http.ErrUseLastResponse
		},
	}

	var bodyReader io.Reader
	if streamReqBody != nil {
		bodyReader = streamReqBody
	} else if len(flow.Request.Body) > 0 {
		bodyReader = bytes.NewReader(flow.Request.Body)
	}
	upReq, err := http.NewRequestWithContext(ctx, flow.Request.Method, flow.Request.URL.String(), bodyReader)
	if err != nil {
		return nil, false, err
	}
	if streamReqBody != nil {
		upReq.ContentLength = streamReqLen
	}
	for k, vals := range flow.Request.Header {
		kl := strings.ToLower(k)
		if kl == "content-length" || kl == "host" || kl == "proxy-connection" || kl == "connection" || kl == "transfer-encoding" {
			continue
		}
		for _, v := range vals {
			upReq.Header.Add(k, v)
		}
	}
	if h := flow.Request.Header.Get("Host"); h != "" {
		upReq.Host = h
	}

	upResp, err := client.Do(upReq)
	if reqPreview != nil {
		flow.Request.Body = reqPreview.Bytes()
	}
	if err != nil {
		return nil, false, err
	}
	defer upResp.Body.Close()

	if shouldStreamResponse(upResp) {
		respPreview := newLimitedBuffer(maxBodyStore)
		if werr := writeStreamingHTTPResponse(clientConn, upResp, protoMajor, protoMinor, closeConn, respPreview); werr != nil {
			return &FlowResponse{
				StatusCode: upResp.StatusCode,
				Header:     upResp.Header.Clone(),
				Body:       respPreview.Bytes(),
			}, true, werr
		}
		return &FlowResponse{
			StatusCode: upResp.StatusCode,
			Header:     upResp.Header.Clone(),
			Body:       respPreview.Bytes(),
		}, true, nil
	}

	respBody, err := io.ReadAll(upResp.Body)
	if err != nil {
		return nil, false, err
	}
	return &FlowResponse{
		StatusCode: upResp.StatusCode,
		Header:     upResp.Header.Clone(),
		Body:       respBody,
	}, false, nil
}

func shouldStreamResponse(resp *http.Response) bool {
	if resp == nil {
		return false
	}
	ct := strings.ToLower(resp.Header.Get("Content-Type"))
	if strings.Contains(ct, "text/event-stream") {
		return true
	}
	if resp.ContentLength < 0 || resp.ContentLength > egressMaxBodyBytes {
		return true
	}
	return false
}

func writeStreamingHTTPResponse(
	w io.Writer,
	upResp *http.Response,
	protoMajor int,
	protoMinor int,
	closeConn bool,
	preview *limitedBuffer,
) error {
	if protoMajor <= 0 {
		protoMajor = 1
		protoMinor = 1
	}
	useChunked := upResp.ContentLength < 0 && (protoMajor > 1 || (protoMajor == 1 && protoMinor >= 1))
	noBody := upResp.Request != nil && upResp.Request.Method == http.MethodHead ||
		upResp.StatusCode == http.StatusNoContent ||
		upResp.StatusCode == http.StatusNotModified ||
		(upResp.StatusCode >= 100 && upResp.StatusCode < 200)

	var head bytes.Buffer
	statusText := http.StatusText(upResp.StatusCode)
	if statusText == "" {
		statusText = "OK"
	}
	fmt.Fprintf(&head, "HTTP/%d.%d %d %s\r\n", protoMajor, protoMinor, upResp.StatusCode, statusText)
	for k, vals := range upResp.Header {
		kl := strings.ToLower(k)
		if kl == "connection" || kl == "proxy-connection" || kl == "keep-alive" ||
			kl == "te" || kl == "trailer" || kl == "transfer-encoding" || kl == "upgrade" || kl == "content-length" {
			continue
		}
		for _, v := range vals {
			fmt.Fprintf(&head, "%s: %s\r\n", k, v)
		}
	}
	if !noBody {
		if upResp.ContentLength >= 0 {
			fmt.Fprintf(&head, "Content-Length: %d\r\n", upResp.ContentLength)
		} else if useChunked {
			head.WriteString("Transfer-Encoding: chunked\r\n")
		} else {
			closeConn = true
		}
	}
	if closeConn {
		head.WriteString("Connection: close\r\n")
	}
	head.WriteString("\r\n")
	if _, err := w.Write(head.Bytes()); err != nil {
		return err
	}
	if noBody {
		return nil
	}

	buf := make([]byte, 32*1024)
	for {
		n, rerr := upResp.Body.Read(buf)
		if n > 0 {
			chunk := buf[:n]
			if preview != nil {
				_, _ = preview.Write(chunk)
			}
			if useChunked {
				if _, err := fmt.Fprintf(w, "%x\r\n", n); err != nil {
					return err
				}
				if _, err := w.Write(chunk); err != nil {
					return err
				}
				if _, err := w.Write([]byte("\r\n")); err != nil {
					return err
				}
			} else {
				if _, err := w.Write(chunk); err != nil {
					return err
				}
			}
		}
		if rerr != nil {
			if errors.Is(rerr, io.EOF) {
				if useChunked {
					_, err := w.Write([]byte("0\r\n\r\n"))
					return err
				}
				return nil
			}
			return rerr
		}
	}
}

func writeProxyHTTPResponse(w io.Writer, pr *FlowResponse, protoMajor, protoMinor int, closeConn bool) error {
	if protoMajor <= 0 {
		protoMajor = 1
		protoMinor = 1
	}
	hdr := pr.Header.Clone()
	if hdr == nil {
		hdr = make(http.Header)
	}
	hdr.Del("Transfer-Encoding")
	hdr.Set("Content-Length", fmt.Sprintf("%d", len(pr.Body)))
	if closeConn {
		hdr.Set("Connection", "close")
	}
	resp := &http.Response{
		StatusCode:    pr.StatusCode,
		ProtoMajor:    protoMajor,
		ProtoMinor:    protoMinor,
		Header:        hdr,
		ContentLength: int64(len(pr.Body)),
		Body:          io.NopCloser(bytes.NewReader(pr.Body)),
		Close:         closeConn,
	}
	return resp.Write(w)
}

func resolveTargetDest(u *url.URL, orig v2net.Destination) (v2net.Destination, string) {
	if u == nil || u.Hostname() == "" {
		sni := ""
		if orig.Address != nil && orig.Address.Family().IsDomain() {
			sni = orig.Address.Domain()
		}
		return orig, sni
	}
	host := u.Hostname()
	portStr := u.Port()
	var port uint16
	if portStr != "" {
		var p int
		_, _ = fmt.Sscanf(portStr, "%d", &p)
		if p > 0 && p <= 65535 {
			port = uint16(p)
		}
	}
	if port == 0 {
		if strings.EqualFold(u.Scheme, "https") {
			port = 443
		} else {
			port = 80
		}
	}
	dest := v2net.TCPDestination(v2net.ParseAddress(host), v2net.Port(port))
	return dest, host
}

func joinHostPortIfNeeded(host string, port v2net.Port, scheme string) string {
	host = strings.TrimSpace(host)
	if host == "" || strings.Contains(host, ":") {
		return host
	}
	if (scheme == "https" && port == 443) || (scheme == "http" && port == 80) || port == 0 {
		return host
	}
	return fmt.Sprintf("%s:%d", host, port)
}

func classifyTLSHandshakeError(err error) string {
	if err == nil {
		return ""
	}
	raw := err.Error()
	low := strings.ToLower(raw)
	switch {
	case strings.Contains(low, "unknown certificate authority"),
		strings.Contains(low, "bad certificate"),
		strings.Contains(low, "certificate unknown"),
		strings.Contains(low, "unknown ca"):
		return "客户端拒收伪造证书（未信任抓包 CA 或开启了 SSL Pinning）：" + raw
	case strings.Contains(low, "eof"),
		strings.Contains(low, "reset"),
		strings.Contains(low, "broken pipe"):
		return "客户端中断 TLS 握手（常见于未信任 CA、SSL Pinning 或本地连接取消）：" + raw
	default:
		return "TLS 握手失败：" + raw
	}
}

func cloneURL(u *url.URL) *url.URL {
	if u == nil {
		return &url.URL{Path: "/"}
	}
	cp := *u
	return &cp
}

// isTLSClientHello 严格匹配标准 TLS Record (0x16 0x03 0x00..0x04)，防止误伤微信 MMTLS (0x16 0xf1 0x03) 等自定义二进制协议。
func isTLSClientHello(br *bufio.Reader) bool {
	head, err := br.Peek(3)
	if err != nil {
		return false
	}
	return head[0] == 0x16 && head[1] == 0x03 && head[2] <= 0x04
}

func isUpgradeRequest(req *http.Request) bool {
	if req == nil {
		return false
	}
	return strings.TrimSpace(req.Header.Get("Upgrade")) != ""
}

func netErrClosed() error {
	return gonet.ErrClosed
}

func isPlainHTTPPrefix(br *bufio.Reader) bool {
	head, err := br.Peek(4)
	if err != nil {
		return false
	}
	s := string(head)
	switch s {
	case "GET ", "POST", "PUT ", "HEAD", "DELE", "OPTI", "PATC", "TRAC":
		return true
	default:
		return false
	}
}

func passthroughConn(ctx context.Context, clientConn gonet.Conn, dest v2net.Destination, dialUpstream EgressDialFunc) error {
	upConn, err := dialUpstream(ctx, dest)
	if err != nil {
		return err
	}
	defer upConn.Close()
	return pipeBidirectional(clientConn, upConn)
}

func pipeBidirectional(a, b gonet.Conn) error {
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		_, _ = io.Copy(b, a)
		if cw, ok := b.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		} else {
			_ = b.Close()
		}
	}()
	go func() {
		defer wg.Done()
		_, _ = io.Copy(a, b)
		if cw, ok := a.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		} else {
			_ = a.Close()
		}
	}()
	wg.Wait()
	return nil
}

type trackedConn struct {
	gonet.Conn
	once    sync.Once
	untrack func()
}

func (c *trackedConn) Close() error {
	c.once.Do(func() {
		if c.untrack != nil {
			c.untrack()
		}
	})
	return c.Conn.Close()
}

type teeReadCloser struct {
	r io.Reader
	c io.Closer
}

func (t *teeReadCloser) Read(p []byte) (int, error) { return t.r.Read(p) }
func (t *teeReadCloser) Close() error               { return t.c.Close() }

// limitedBuffer 仅保存前 cap 字节作为抓包预览，写入溢出后继续吞吐返回 len(p), nil，绝不截断真实流。
type limitedBuffer struct {
	cap int
	buf bytes.Buffer
}

func newLimitedBuffer(cap int) *limitedBuffer {
	return &limitedBuffer{cap: cap}
}

func (b *limitedBuffer) Write(p []byte) (int, error) {
	if rem := b.cap - b.buf.Len(); rem > 0 {
		if len(p) <= rem {
			b.buf.Write(p)
		} else {
			b.buf.Write(p[:rem])
		}
	}
	return len(p), nil
}

func (b *limitedBuffer) Bytes() []byte {
	return append([]byte(nil), b.buf.Bytes()...)
}

type peekedConn struct {
	gonet.Conn
	r *bufio.Reader
}

func (c *peekedConn) Read(p []byte) (int, error) {
	return c.r.Read(p)
}
