package mitmctl

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	gonet "net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	gocert "github.com/lqqyt2423/go-mitmproxy/cert"
	v2net "github.com/v2fly/v2ray-core/v5/common/net"
	"github.com/v2fly/v2ray-core/v5/main/z/rvstore"
)

func TestEgressTapShouldTap(t *testing.T) {
	eng := NewEgressTapEngine(rvstore.MitmProfile{
		Enabled:      true,
		OutboundTags: []string{"server183", "sr_jiang"},
		Hosts:        []string{"*.api.com", "shop.test"},
		SSLMode:      "exclude",
		IgnoreHosts:  []string{"ignored.example.com"},
		Report:       rvstore.MitmReportConfig{Enabled: true, Endpoint: "http://report.local:19600/ingest"},
	}, nil, NewFlowStore(10), nil, nil, nil, nil)
	eng.active.Store(true)

	tcpDomain := func(d string, p uint16) v2net.Destination {
		return v2net.TCPDestination(v2net.DomainAddress(d), v2net.Port(p))
	}

	if !eng.ShouldTap("server183", tcpDomain("v1.api.com", 443)) {
		t.Fatal("expected server183 + v1.api.com to match")
	}
	if eng.ShouldTap("direct", tcpDomain("v1.api.com", 443)) {
		t.Fatal("unlisted outbound tag should not match")
	}
	if eng.ShouldTap("server183", tcpDomain("other.org", 443)) {
		t.Fatal("unlisted host should not match when Hosts whitelist is set")
	}
	if eng.ShouldTap("server183", tcpDomain("ignored.example.com", 443)) {
		t.Fatal("ignored host must override")
	}
	if eng.ShouldTap("server183", tcpDomain("report.local", 19600)) {
		t.Fatal("report endpoint must never be tapped (loop protection)")
	}
	if eng.ShouldTap("server183", v2net.TCPDestination(v2net.IPAddress([]byte{127, 0, 0, 1}), 8080)) {
		t.Fatal("loopback IP must not be tapped")
	}
	if eng.ShouldTap("server183", v2net.UDPDestination(v2net.DomainAddress("v1.api.com"), 443)) {
		t.Fatal("UDP must not be tapped")
	}
}

func TestEgressTapHTTPAndRewriteAndMapRemote(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"path":"` + r.URL.Path + `","orig":"yes"}`))
	}))
	defer srv.Close()

	u, _ := url.Parse(srv.URL)
	srvHost := u.Hostname()
	srvPort := u.Port()

	fs := NewFlowStore(20)
	prof := rvstore.MitmProfile{
		Enabled:      true,
		OutboundTags: []string{"server183"},
		MapRemote: []rvstore.MitmMapRemoteRule{{
			ID:       "mr1",
			Enabled:  true,
			Note:     "rewrite-path",
			FromHost: "demo.local",
			FromPath: "/old",
			ToHost:   srvHost,
			ToPort:   srvPort,
			ToPath:   "/new",
		}},
		RewriteRules: []rvstore.MitmRewriteRule{{
			ID:          "rw1",
			Enabled:     true,
			Note:        "patch-json",
			Host:        srvHost,
			Action:      "modify_response",
			FindText:    `"orig":"yes"`,
			ReplaceText: `"orig":"patched"`,
		}},
	}

	recorder := NewRecorderAddon(fs)
	reporter := NewReportAddon(rvstore.MitmReportConfig{}, fs)
	defer reporter.Close()
	mapRemote := NewMapRemoteAddon(prof.MapRemote, fs)
	rewriter := NewRewriteAddon(prof.RewriteRules, fs, func(f *Flow) {
		recorder.Response(f)
	})

	ca, err := gocert.NewSelfSignCA(t.TempDir())
	if err != nil {
		t.Fatalf("NewSelfSignCA: %v", err)
	}
	eng := NewEgressTapEngine(prof, ca, fs, mapRemote, rewriter, recorder, reporter)

	cSide, tapSide := gonet.Pipe()
	errCh := make(chan error, 1)
	dest := v2net.TCPDestination(v2net.DomainAddress("demo.local"), 80)
	dialUpstream := func(ctx context.Context, target v2net.Destination) (gonet.Conn, error) {
		addr := gonet.JoinHostPort(target.Address.String(), target.Port.String())
		return (&gonet.Dialer{}).DialContext(ctx, "tcp", addr)
	}

	go func() {
		errCh <- eng.Handle(context.Background(), "server183", dest, tapSide, dialUpstream)
	}()

	reqRaw := "GET /old HTTP/1.1\r\nHost: demo.local\r\nConnection: close\r\n\r\n"
	if _, err := cSide.Write([]byte(reqRaw)); err != nil {
		t.Fatalf("client write: %v", err)
	}
	respBytes, err := io.ReadAll(cSide)
	_ = cSide.Close()
	if err != nil {
		t.Fatalf("client read: %v", err)
	}
	if herr := <-errCh; herr != nil {
		t.Fatalf("tap handle err: %v", herr)
	}
	if !strings.Contains(string(respBytes), `{"path":"/new","orig":"patched"}`) {
		t.Fatalf("unexpected tapped HTTP response: %s", string(respBytes))
	}

	flows := fs.List()
	if len(flows) != 1 || flows[0].OutboundTag != "server183" || len(flows[0].MatchedRules) != 2 {
		t.Fatalf("unexpected captured flows: %+v", flows)
	}
	rows, _, _ := fs.Filter(FlowFilter{OutboundTag: "server183", OnlyMatched: true})
	if len(rows) != 1 {
		t.Fatalf("OutboundTag filter failed: %+v", rows)
	}
}

func TestEgressTapHTTPSAndMockAndPassthrough(t *testing.T) {
	tlsSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("upstream-https-ok"))
	}))
	defer tlsSrv.Close()
	u, _ := url.Parse(tlsSrv.URL)

	ca, err := gocert.NewSelfSignCA(t.TempDir())
	if err != nil {
		t.Fatalf("NewSelfSignCA: %v", err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(ca.GetRootCA())

	fs := NewFlowStore(20)
	prof := rvstore.MitmProfile{
		Enabled:      true,
		OutboundTags: []string{"server183"},
		SslInsecure:  true,
		RewriteRules: []rvstore.MitmRewriteRule{{
			ID:          "rw-mock",
			Enabled:     true,
			Note:        "mock-tls",
			Host:        "api.secure.test",
			Path:        "/mock",
			Action:      "mock",
			StatusCode:  201,
			ReplaceBody: `{"mocked":true}`,
		}},
	}

	recorder := NewRecorderAddon(fs)
	reporter := NewReportAddon(rvstore.MitmReportConfig{}, fs)
	defer reporter.Close()
	mapRemote := NewMapRemoteAddon(nil, fs)
	rewriter := NewRewriteAddon(prof.RewriteRules, fs, func(f *Flow) {
		recorder.Response(f)
	})
	eng := NewEgressTapEngine(prof, ca, fs, mapRemote, rewriter, recorder, reporter)

	// 1. HTTPS Mock over net.Pipe
	c1, t1 := gonet.Pipe()
	done1 := make(chan error, 1)
	go func() {
		done1 <- eng.Handle(context.Background(), "server183", v2net.TCPDestination(v2net.DomainAddress("api.secure.test"), 443), t1, func(ctx context.Context, target v2net.Destination) (gonet.Conn, error) {
			return nil, errors.New("mocked request should not dial upstream")
		})
	}()
	tlsClient1 := tls.Client(c1, &tls.Config{ServerName: "api.secure.test", RootCAs: pool})
	_, _ = io.WriteString(tlsClient1, "GET /mock HTTP/1.1\r\nHost: api.secure.test\r\nConnection: close\r\n\r\n")
	raw1, err := io.ReadAll(tlsClient1)
	_ = tlsClient1.Close()
	if err != nil {
		t.Fatalf("read mock tls resp: %v", err)
	}
	if err := <-done1; err != nil {
		t.Fatalf("tls mock handle err: %v", err)
	}
	if !strings.Contains(string(raw1), "201 Created") || !strings.Contains(string(raw1), `{"mocked":true}`) {
		t.Fatalf("unexpected mocked HTTPS response: %s", string(raw1))
	}

	// 2. HTTPS real upstream dial
	c2, t2 := gonet.Pipe()
	done2 := make(chan error, 1)
	realDest := v2net.TCPDestination(v2net.ParseAddress(u.Hostname()), 443)
	dialRealTLS := func(ctx context.Context, target v2net.Destination) (gonet.Conn, error) {
		return (&gonet.Dialer{}).DialContext(ctx, "tcp", u.Host)
	}
	go func() {
		done2 <- eng.Handle(context.Background(), "server183", realDest, t2, dialRealTLS)
	}()
	tlsClient2 := tls.Client(c2, &tls.Config{ServerName: u.Hostname(), RootCAs: pool})
	_, _ = io.WriteString(tlsClient2, "GET /live HTTP/1.1\r\nHost: "+u.Host+"\r\nConnection: close\r\n\r\n")
	raw2, err := io.ReadAll(tlsClient2)
	_ = tlsClient2.Close()
	if err != nil {
		t.Fatalf("read real tls resp: %v", err)
	}
	if err := <-done2; err != nil {
		t.Fatalf("tls real handle err: %v", err)
	}
	if !strings.Contains(string(raw2), "upstream-https-ok") {
		t.Fatalf("unexpected real HTTPS response: %s", string(raw2))
	}
	if fs.Len() != 2 {
		t.Fatalf("expected 2 HTTPS flows recorded, got %d", fs.Len())
	}

	// 3. Non-HTTP binary TCP passthrough
	echoLn, err := gonet.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen echo: %v", err)
	}
	defer echoLn.Close()
	go func() {
		c, err := echoLn.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		_, _ = io.Copy(c, c)
	}()
	c3, t3 := gonet.Pipe()
	done3 := make(chan error, 1)
	go func() {
		done3 <- eng.Handle(context.Background(), "server183", v2net.TCPDestination(v2net.IPAddress([]byte{127, 0, 0, 1}), 9000), t3, func(ctx context.Context, target v2net.Destination) (gonet.Conn, error) {
			return gonet.DialTimeout("tcp", echoLn.Addr().String(), 2*time.Second)
		})
	}()
	binaryMsg := []byte{0x01, 0x02, 0x03, 0x04, 'R', 'A', 'W'}
	_, _ = c3.Write(binaryMsg)
	_ = c3.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, len(binaryMsg))
	if _, err := io.ReadFull(c3, buf); err != nil {
		t.Fatalf("passthrough echo read: %v", err)
	}
	_ = c3.Close()
	if err := <-done3; err != nil {
		t.Fatalf("passthrough err: %v", err)
	}
	if !bytes.Equal(buf, binaryMsg) {
		t.Fatalf("passthrough corrupted payload: %x", buf)
	}
}

func TestEgressTapTLSHandshakeFailureRecorded(t *testing.T) {
	ca, err := gocert.NewSelfSignCA(t.TempDir())
	if err != nil {
		t.Fatalf("NewSelfSignCA: %v", err)
	}
	fs := NewFlowStore(20)
	prof := rvstore.MitmProfile{
		Enabled:      true,
		OutboundTags: []string{"server183"},
	}
	recorder := NewRecorderAddon(fs)
	reporter := NewReportAddon(rvstore.MitmReportConfig{}, fs)
	defer reporter.Close()
	eng := NewEgressTapEngine(prof, ca, fs, NewMapRemoteAddon(nil, fs), NewRewriteAddon(nil, fs, nil), recorder, reporter)

	c, tapConn := gonet.Pipe()
	done := make(chan error, 1)
	go func() {
		done <- eng.Handle(context.Background(), "server183", v2net.TCPDestination(v2net.DomainAddress("pinning.example.com"), 443), tapConn, func(ctx context.Context, target v2net.Destination) (gonet.Conn, error) {
			return nil, errors.New("should not dial upstream when client TLS handshake fails")
		})
	}()

	// 客户端使用空信任池，模拟系统未信任 CA 或 App 开启 SSL Pinning 拒收证书
	tlsClient := tls.Client(c, &tls.Config{
		ServerName: "pinning.example.com",
		RootCAs:    x509.NewCertPool(),
	})
	_ = tlsClient.SetDeadline(time.Now().Add(3 * time.Second))
	if err := tlsClient.Handshake(); err == nil {
		t.Fatalf("expected client TLS handshake to fail with empty trust pool")
	}
	_ = tlsClient.Close()
	if err := <-done; err == nil {
		t.Fatalf("expected server Handle to report TLS handshake error")
	}

	items := fs.List()
	if len(items) != 1 {
		t.Fatalf("expected 1 recorded TLS failure flow, got %d", len(items))
	}
	got := items[0]
	if !got.TLSFailed || got.Method != "TLS" || got.Host != "pinning.example.com" || got.OutboundTag != "server183" {
		t.Fatalf("unexpected recorded TLS failure summary: %+v", got)
	}
	if !strings.Contains(got.Error, "客户端") {
		t.Fatalf("expected Chinese TLS diagnosis in error, got %q", got.Error)
	}
}

func TestEgressTapMMTLSPassthrough(t *testing.T) {
	ca, err := gocert.NewSelfSignCA(t.TempDir())
	if err != nil {
		t.Fatalf("NewSelfSignCA: %v", err)
	}
	echoLn, err := gonet.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen echo: %v", err)
	}
	defer echoLn.Close()
	go func() {
		c, err := echoLn.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		_, _ = io.Copy(c, c)
	}()

	fs := NewFlowStore(10)
	eng := NewEgressTapEngine(rvstore.MitmProfile{
		Enabled:      true,
		OutboundTags: []string{"direct"},
	}, ca, fs, NewMapRemoteAddon(nil, fs), NewRewriteAddon(nil, fs, nil), NewRecorderAddon(fs), NewReportAddon(rvstore.MitmReportConfig{}, fs))
	defer eng.Close()

	// 微信 MMTLS 以 0x16 0xf1 0x03 开头，不是标准 TLS (0x16 0x03)
	mmtlsPayload := []byte{0x16, 0xf1, 0x03, 0x00, 0x08, 'M', 'M', 'T', 'L', 'S'}
	c, tapConn := gonet.Pipe()
	done := make(chan error, 1)
	go func() {
		done <- eng.Handle(context.Background(), "direct", v2net.TCPDestination(v2net.DomainAddress("szextshort.weixin.qq.com"), 443), tapConn, func(ctx context.Context, target v2net.Destination) (gonet.Conn, error) {
			return gonet.DialTimeout("tcp", echoLn.Addr().String(), 2*time.Second)
		})
	}()

	_, _ = c.Write(mmtlsPayload)
	_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
	got := make([]byte, len(mmtlsPayload))
	if _, err := io.ReadFull(c, got); err != nil {
		t.Fatalf("mmtls passthrough read failed: %v", err)
	}
	_ = c.Close()
	if err := <-done; err != nil {
		t.Fatalf("mmtls Handle error: %v", err)
	}
	if !bytes.Equal(got, mmtlsPayload) {
		t.Fatalf("mmtls payload mismatch: got %x want %x", got, mmtlsPayload)
	}
	if fs.Len() != 0 {
		t.Fatalf("expected 0 HTTP flows recorded for MMTLS passthrough, got %d", fs.Len())
	}
}

func TestEgressTapNonHTTPOverTLSPassthrough(t *testing.T) {
	ca, err := gocert.NewSelfSignCA(t.TempDir())
	if err != nil {
		t.Fatalf("NewSelfSignCA: %v", err)
	}
	leaf, err := ca.GetCert("mqtt.example.test")
	if err != nil {
		t.Fatalf("GetCert: %v", err)
	}
	tlsLn, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{*leaf}})
	if err != nil {
		t.Fatalf("tls.Listen: %v", err)
	}
	defer tlsLn.Close()
	go func() {
		c, err := tlsLn.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		_, _ = io.Copy(c, c)
	}()

	pool := x509.NewCertPool()
	pool.AddCert(ca.GetRootCA())
	fs := NewFlowStore(10)
	eng := NewEgressTapEngine(rvstore.MitmProfile{
		Enabled:      true,
		OutboundTags: []string{"direct"},
		SslInsecure:  true,
	}, ca, fs, NewMapRemoteAddon(nil, fs), NewRewriteAddon(nil, fs, nil), NewRecorderAddon(fs), NewReportAddon(rvstore.MitmReportConfig{}, fs))
	defer eng.Close()

	c, tapConn := gonet.Pipe()
	done := make(chan error, 1)
	go func() {
		done <- eng.Handle(context.Background(), "direct", v2net.TCPDestination(v2net.DomainAddress("mqtt.example.test"), 8883), tapConn, func(ctx context.Context, target v2net.Destination) (gonet.Conn, error) {
			return gonet.DialTimeout("tcp", tlsLn.Addr().String(), 2*time.Second)
		})
	}()

	tlsClient := tls.Client(c, &tls.Config{ServerName: "mqtt.example.test", RootCAs: pool})
	msg := []byte("MQTT-BINARY-FRAME-12345\n")
	_, _ = tlsClient.Write(msg)
	_ = tlsClient.SetReadDeadline(time.Now().Add(3 * time.Second))
	got := make([]byte, len(msg))
	if _, err := io.ReadFull(tlsClient, got); err != nil {
		t.Fatalf("read TLS non-HTTP echo failed: %v", err)
	}
	_ = tlsClient.Close()
	if err := <-done; err != nil {
		t.Fatalf("non-HTTP TLS Handle error: %v", err)
	}
	if !bytes.Equal(got, msg) {
		t.Fatalf("non-HTTP TLS echo mismatch: got %q want %q", got, msg)
	}
}

func TestEgressTapStreamingUploadDownloadAndSSE(t *testing.T) {
	ca, err := gocert.NewSelfSignCA(t.TempDir())
	if err != nil {
		t.Fatalf("NewSelfSignCA: %v", err)
	}

	sseRelease := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/big":
			n, err := io.Copy(io.Discard, r.Body)
			if err != nil {
				http.Error(w, err.Error(), 500)
				return
			}
			w.Header().Set("X-Recv-Len", fmt.Sprintf("%d", n))
			respSize := 6 * 1024 * 1024 // 6MB > 5MB
			w.Header().Set("Content-Length", fmt.Sprintf("%d", respSize))
			chunk := bytes.Repeat([]byte("Z"), 64*1024)
			for rem := respSize; rem > 0; rem -= len(chunk) {
				if rem < len(chunk) {
					_, _ = w.Write(chunk[:rem])
					break
				}
				_, _ = w.Write(chunk)
			}
		case "/sse":
			w.Header().Set("Content-Type", "text/event-stream")
			w.Header().Set("Cache-Control", "no-cache")
			_, _ = w.Write([]byte("data: first\n\n"))
			if f, ok := w.(http.Flusher); ok {
				f.Flush()
			}
			<-sseRelease
			_, _ = w.Write([]byte("data: second\n\n"))
			if f, ok := w.(http.Flusher); ok {
				f.Flush()
			}
		}
	}))
	defer srv.Close()
	u, _ := url.Parse(srv.URL)

	fs := NewFlowStore(20)
	eng := NewEgressTapEngine(rvstore.MitmProfile{
		Enabled:      true,
		OutboundTags: []string{"direct"},
	}, ca, fs, NewMapRemoteAddon(nil, fs), NewRewriteAddon(nil, fs, nil), NewRecorderAddon(fs), NewReportAddon(rvstore.MitmReportConfig{}, fs))
	defer eng.Close()

	dialSrv := func(ctx context.Context, target v2net.Destination) (gonet.Conn, error) {
		return (&gonet.Dialer{}).DialContext(ctx, "tcp", u.Host)
	}
	dest := v2net.TCPDestination(v2net.ParseAddress(u.Hostname()), 80)

	// 1. >5MB 上传 + >5MB 下载零截断验证
	c1, tap1 := gonet.Pipe()
	done1 := make(chan error, 1)
	go func() {
		done1 <- eng.Handle(context.Background(), "direct", dest, tap1, dialSrv)
	}()
	const sixMB = 6 * 1024 * 1024
	go func() {
		_, _ = fmt.Fprintf(c1, "POST /big HTTP/1.1\r\nHost: %s\r\nContent-Length: %d\r\nConnection: close\r\n\r\n", u.Host, sixMB)
		block := bytes.Repeat([]byte("A"), 64*1024)
		for rem := sixMB; rem > 0; rem -= len(block) {
			_, _ = c1.Write(block)
		}
	}()
	br1 := bufio.NewReaderSize(c1, 64*1024)
	resp1, err := http.ReadResponse(br1, &http.Request{Method: http.MethodPost})
	if err != nil {
		t.Fatalf("read /big response: %v", err)
	}
	if resp1.Header.Get("X-Recv-Len") != fmt.Sprintf("%d", sixMB) {
		t.Fatalf("upstream received truncated upload: got %q want %d", resp1.Header.Get("X-Recv-Len"), sixMB)
	}
	body1, err := io.ReadAll(resp1.Body)
	_ = resp1.Body.Close()
	_ = c1.Close()
	if err != nil {
		t.Fatalf("read /big body: %v", err)
	}
	if len(body1) != sixMB {
		t.Fatalf("downloaded response truncated: got %d want %d", len(body1), sixMB)
	}
	if err := <-done1; err != nil {
		t.Fatalf("/big Handle error: %v", err)
	}

	// 2. SSE 流式即时到达验证（第一个事件必须在 upstream 关闭前收到）
	c2, tap2 := gonet.Pipe()
	done2 := make(chan error, 1)
	go func() {
		done2 <- eng.Handle(context.Background(), "direct", dest, tap2, dialSrv)
	}()
	_, _ = fmt.Fprintf(c2, "GET /sse HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n", u.Host)
	br2 := bufio.NewReader(c2)
	resp2, err := http.ReadResponse(br2, &http.Request{Method: http.MethodGet})
	if err != nil {
		t.Fatalf("read /sse header: %v", err)
	}
	lineCh := make(chan string, 4)
	go func() {
		lineReader := bufio.NewReader(resp2.Body)
		for {
			line, rerr := lineReader.ReadString('\n')
			if line != "" {
				lineCh <- line
			}
			if rerr != nil {
				close(lineCh)
				return
			}
		}
	}()

	select {
	case line := <-lineCh:
		if strings.TrimSpace(line) != "data: first" {
			t.Fatalf("unexpected first SSE line: %q", line)
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("timed out waiting for first SSE chunk before upstream closed (buffering regression)")
	}
	close(sseRelease)
	var rest strings.Builder
	for line := range lineCh {
		rest.WriteString(line)
	}
	_ = resp2.Body.Close()
	_ = c2.Close()
	if !strings.Contains(rest.String(), "data: second") {
		t.Fatalf("missing second SSE event: %q", rest.String())
	}
	<-done2
}

func TestEgressTapCloseReleasesIdleKeepAlive(t *testing.T) {
	ca, err := gocert.NewSelfSignCA(t.TempDir())
	if err != nil {
		t.Fatalf("NewSelfSignCA: %v", err)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("pong"))
	}))
	defer srv.Close()
	u, _ := url.Parse(srv.URL)

	fs := NewFlowStore(10)
	eng := NewEgressTapEngine(rvstore.MitmProfile{
		Enabled:      true,
		OutboundTags: []string{"direct"},
	}, ca, fs, NewMapRemoteAddon(nil, fs), NewRewriteAddon(nil, fs, nil), NewRecorderAddon(fs), NewReportAddon(rvstore.MitmReportConfig{}, fs))

	c, tapConn := gonet.Pipe()
	defer c.Close()
	done := make(chan error, 1)
	go func() {
		done <- eng.Handle(context.Background(), "direct", v2net.TCPDestination(v2net.ParseAddress(u.Hostname()), 80), tapConn, func(ctx context.Context, target v2net.Destination) (gonet.Conn, error) {
			return (&gonet.Dialer{}).DialContext(ctx, "tcp", u.Host)
		})
	}()

	// 发一次 keep-alive 请求后不关闭连接，使其挂在下一个 http.ReadRequest Wait 上
	_, _ = fmt.Fprintf(c, "GET /ping HTTP/1.1\r\nHost: %s\r\n\r\n", u.Host)
	resp, err := http.ReadResponse(bufio.NewReader(c), &http.Request{Method: http.MethodGet})
	if err != nil {
		t.Fatalf("read keep-alive response: %v", err)
	}
	_, _ = io.ReadAll(resp.Body)
	_ = resp.Body.Close()

	// 调用 Close() 后 Handle 必须立刻退出，不能傻等超时
	eng.Close()
	select {
	case <-done:
	case <-time.After(1 * time.Second):
		t.Fatalf("Close() did not tear down idle keep-alive connection within 1s")
	}
}
