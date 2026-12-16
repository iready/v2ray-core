package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	goruntime "runtime"
	"runtime/debug"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	core "github.com/v2fly/v2ray-core/v5"
	"github.com/v2fly/v2ray-core/v5/main/z/wire"
)

const tvProxyVersion = "tv-proxy/1.0"

var errManualReconnect = errors.New("manual reconnect requested")

// defaultRocketURL can be stamped at build time via -ldflags "-X main.defaultRocketURL=...";
// tokens/signatures are never hardcoded and must come from env or flags.
var defaultRocketURL string

type statusSnapshot struct {
	Running          bool   `json:"running"`
	WireConnected    bool   `json:"wireConnected"`
	ProxyReady       bool   `json:"proxyReady"`
	HTTPProxy        string `json:"httpProxy"`
	ServerKey        string `json:"serverKey"`
	OutboundTag      string `json:"outboundTag"`
	OutboundProtocol string `json:"outboundProtocol"`
	OutboundAddress  string `json:"outboundAddress"`
	Version          int32  `json:"version"`
	HeapMB           int    `json:"heapMb"`
	LastError        string `json:"lastError"`
}

type controller struct {
	addr       string
	token      string
	sign       string
	machine    string
	tlsMode    string
	httpPort   int
	statusPort int

	applyMu      sync.Mutex
	coreInstance *core.Instance

	stateMu          sync.RWMutex
	wireConnected    bool
	proxyReady       bool
	serverKey        string
	outbound         OutboundSummary
	version          atomic.Int32
	lastError        string
	reconnectTrigger chan struct{}
}

func main() {
	showVersion := flag.Bool("version", false, "print version and exit")
	addrFlag := flag.String("addr", "", "Rocket WebSocket address (wss://host/rpc)")
	tokenFlag := flag.String("token", "", "Rocket agent token (prefer TV_PROXY_TOKEN env)")
	signFlag := flag.String("sign", "", "Rocket agent sign (prefer TV_PROXY_SIGN env)")
	machineFlag := flag.String("machine", "philips-tv", "machine name reported to Rocket")
	httpPortFlag := flag.Int("http-port", 10809, "loopback HTTP proxy listen port")
	statusPortFlag := flag.Int("status-port", 10810, "loopback status HTTP API port")
	dnsFlag := flag.String("dns", "223.5.5.5:53,119.29.29.29:53", "fallback DNS servers for Android")
	tlsModeFlag := flag.String("tls-mode", "embed", "mTLS mode: embed | off")
	watchStdinFlag := flag.Bool("watch-stdin", false, "exit when stdin reaches EOF (parent process died)")
	flag.Parse()

	if *showVersion {
		fmt.Println(tvProxyVersion)
		return
	}

	// Hard cap Go heap for 1 GB RAM Android TVs.
	debug.SetMemoryLimit(24 << 20)
	debug.SetGCPercent(50)

	installAndroidFallbackDNS(*dnsFlag)

	addr := strings.TrimSpace(*addrFlag)
	if addr == "" {
		addr = strings.TrimSpace(defaultRocketURL)
	}
	token := strings.TrimSpace(*tokenFlag)
	if token == "" {
		token = strings.TrimSpace(os.Getenv("TV_PROXY_TOKEN"))
	}
	sign := strings.TrimSpace(*signFlag)
	if sign == "" {
		sign = strings.TrimSpace(os.Getenv("TV_PROXY_SIGN"))
	}

	ctl := &controller{
		addr:             addr,
		token:            token,
		sign:             sign,
		machine:          strings.TrimSpace(*machineFlag),
		tlsMode:          strings.TrimSpace(*tlsModeFlag),
		httpPort:         *httpPortFlag,
		statusPort:       *statusPortFlag,
		reconnectTrigger: make(chan struct{}, 1),
	}
	if ctl.machine == "" {
		ctl.machine = "philips-tv"
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	if *watchStdinFlag {
		go func() {
			_, _ = io.Copy(io.Discard, os.Stdin)
			log.Printf("parent stdin closed; shutting down tv-proxy")
			stop()
		}()
	}

	ctl.startStatusServer(ctx)
	if ctl.addr == "" || ctl.token == "" {
		ctl.setError("missing Rocket address or token")
		log.Printf("tv-proxy idling: %s", ctl.snapshot().LastError)
		<-ctx.Done()
		return
	}

	ctl.runSyncLoop(ctx)
	ctl.shutdownCore()
}

func installAndroidFallbackDNS(rawServers string) {
	if _, err := os.Stat("/etc/resolv.conf"); err == nil {
		return
	}
	var servers []string
	for _, part := range strings.Split(rawServers, ",") {
		s := strings.TrimSpace(part)
		if s == "" {
			continue
		}
		if _, _, err := net.SplitHostPort(s); err != nil {
			s = net.JoinHostPort(s, "53")
		}
		servers = append(servers, s)
	}
	if len(servers) == 0 {
		servers = []string{"223.5.5.5:53", "119.29.29.29:53"}
	}
	var idx atomic.Uint32
	net.DefaultResolver = &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			n := idx.Add(1) - 1
			target := servers[int(n)%len(servers)]
			d := net.Dialer{Timeout: 3 * time.Second}
			return d.DialContext(ctx, network, target)
		},
	}
	log.Printf("android /etc/resolv.conf absent; fallback DNS configured: %v", servers)
}

func (c *controller) startStatusServer(ctx context.Context) {
	mux := http.NewServeMux()
	mux.HandleFunc("/status", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		_ = json.NewEncoder(w).Encode(c.snapshot())
	})
	mux.HandleFunc("/reconnect", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", http.MethodPost)
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		select {
		case c.reconnectTrigger <- struct{}{}:
		default:
		}
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		_, _ = w.Write([]byte(`{"ok":true}`))
	})

	addr := fmt.Sprintf("127.0.0.1:%d", c.statusPort)
	srv := &http.Server{
		Addr:              addr,
		Handler:           mux,
		ReadHeaderTimeout: 3 * time.Second,
	}
	go func() {
		var ln net.Listener
		var err error
		for attempt := 0; attempt < 15; attempt++ {
			if ctx.Err() != nil {
				return
			}
			ln, err = net.Listen("tcp", addr)
			if err == nil {
				break
			}
			select {
			case <-ctx.Done():
				return
			case <-time.After(300 * time.Millisecond):
			}
		}
		if err != nil {
			c.setError(fmt.Sprintf("status server failed: %v", err))
			log.Printf("status server failed: %v", err)
			return
		}
		if err := srv.Serve(ln); err != nil && err != http.ErrServerClosed {
			c.setError(fmt.Sprintf("status server failed: %v", err))
			log.Printf("status server failed: %v", err)
		}
	}()
	go func() {
		<-ctx.Done()
		sctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = srv.Shutdown(sctx)
	}()
}

func (c *controller) runSyncLoop(ctx context.Context) {
	backoffs := []time.Duration{2 * time.Second, 5 * time.Second, 15 * time.Second, 30 * time.Second}
	attempt := 0
	for {
		if ctx.Err() != nil {
			return
		}
		connected, err := c.connectAndServeOnce(ctx)
		c.setWireConnected(false)
		if ctx.Err() != nil {
			return
		}
		if connected {
			attempt = 0
		}
		if errors.Is(err, errManualReconnect) {
			log.Printf("manual reconnect requested; reconnecting immediately")
			attempt = 0
			continue
		}
		if err != nil {
			c.setError(err.Error())
			log.Printf("wire sync disconnected: %v", err)
		}
		wait := backoffs[attempt]
		if attempt < len(backoffs)-1 {
			attempt++
		}
		select {
		case <-ctx.Done():
			return
		case <-c.reconnectTrigger:
			attempt = 0
		case <-time.After(wait):
		}
	}
}

func (c *controller) connectAndServeOnce(ctx context.Context) (bool, error) {
	tlsCfg, err := wire.TLSOptions{Mode: c.tlsMode}.ForURL(c.addr)
	if err != nil {
		return false, fmt.Errorf("tls setup: %w", err)
	}
	client, err := wire.Dial(c.addr, c.token, c.sign, tlsCfg)
	if err != nil {
		return false, fmt.Errorf("wire dial: %w", err)
	}
	defer client.Close()

	client.SetPushHandlers(
		func(payload *wire.ConfigPayload) {
			if err := c.applyPayload(payload); err != nil {
				c.setError(err.Error())
				log.Printf("apply pushed config: %v", err)
			}
		},
		nil,
		nil,
		nil,
	)
	client.Start()

	helloCtx, cancelHello := context.WithTimeout(ctx, 20*time.Second)
	payload, err := client.Hello(helloCtx, c.machine)
	cancelHello()
	if err != nil {
		return false, fmt.Errorf("wire hello: %w", err)
	}
	c.setWireConnected(true)
	if err := c.applyPayload(payload); err != nil {
		c.setError(err.Error())
		log.Printf("apply initial config: %v", err)
	} else {
		c.clearError()
	}

	pingCtx, cancelPing := context.WithCancel(ctx)
	defer cancelPing()
	client.StartPingLoop(pingCtx, func() int32 { return c.version.Load() })

	waitCh := make(chan error, 1)
	go func() { waitCh <- client.Wait(ctx) }()

	select {
	case <-ctx.Done():
		return true, ctx.Err()
	case <-c.reconnectTrigger:
		return true, errManualReconnect
	case err := <-waitCh:
		return true, err
	}
}

func (c *controller) applyPayload(payload *wire.ConfigPayload) error {
	if payload == nil {
		return fmt.Errorf("empty config payload")
	}
	if !payload.Ok {
		return fmt.Errorf("server error: %s", payload.Msg)
	}
	if len(payload.Config) == 0 {
		return fmt.Errorf("no server config items")
	}

	var firstErr error
	for _, item := range payload.Config {
		if strings.TrimSpace(item.Config) == "" {
			continue
		}
		v2Cfg, _, summary, err := SanitizeForTVProxy(item.Config, c.httpPort)
		if err != nil {
			firstErr = fmt.Errorf("key %s: %w", item.Key, err)
			continue
		}
		if err := c.swapCore(v2Cfg, item.Key, summary, payload.Version); err != nil {
			firstErr = fmt.Errorf("start %s: %w", item.Key, err)
			continue
		}
		c.clearError()
		log.Printf("tv-proxy active: key=%s ver=%d outbound=%s(%s %s:%d) http=127.0.0.1:%d",
			item.Key, payload.Version, summary.Tag, summary.Protocol, summary.Address, summary.Port, c.httpPort)
		return nil
	}
	if firstErr != nil {
		return firstErr
	}
	return fmt.Errorf("no usable outbound config")
}

func (c *controller) swapCore(v2Cfg *core.Config, key string, summary OutboundSummary, version int32) error {
	c.applyMu.Lock()
	defer c.applyMu.Unlock()

	// 先构建新实例，确认配置合法后再关闭旧实例，避免坏配置导致当前可用代理一起中断。
	inst, err := core.New(v2Cfg)
	if err != nil {
		return err
	}

	if c.coreInstance != nil {
		_ = c.coreInstance.Close()
		c.coreInstance = nil
	}
	c.setProxyReady(false)

	for attempt := 0; attempt < 2; attempt++ {
		if attempt > 0 {
			inst, err = core.New(v2Cfg)
			if err != nil {
				return err
			}
		}
		err = inst.Start()
		if err == nil {
			break
		}
		_ = inst.Close()
		if attempt == 0 && strings.Contains(err.Error(), "address already in use") {
			time.Sleep(500 * time.Millisecond)
			continue
		}
		return err
	}
	c.coreInstance = inst
	c.version.Store(version)
	c.stateMu.Lock()
	c.serverKey = key
	c.outbound = summary
	c.proxyReady = true
	c.stateMu.Unlock()
	return nil
}

func (c *controller) shutdownCore() {
	c.applyMu.Lock()
	defer c.applyMu.Unlock()
	if c.coreInstance != nil {
		_ = c.coreInstance.Close()
		c.coreInstance = nil
	}
	c.setProxyReady(false)
}

func (c *controller) setWireConnected(ok bool) {
	c.stateMu.Lock()
	defer c.stateMu.Unlock()
	c.wireConnected = ok
}

func (c *controller) setProxyReady(ready bool) {
	c.stateMu.Lock()
	defer c.stateMu.Unlock()
	c.proxyReady = ready
}

func (c *controller) setError(msg string) {
	c.stateMu.Lock()
	defer c.stateMu.Unlock()
	c.lastError = msg
}

func (c *controller) clearError() {
	c.stateMu.Lock()
	defer c.stateMu.Unlock()
	c.lastError = ""
}

func (c *controller) snapshot() statusSnapshot {
	var ms goruntime.MemStats
	goruntime.ReadMemStats(&ms)
	c.stateMu.RLock()
	defer c.stateMu.RUnlock()
	return statusSnapshot{
		Running:          true,
		WireConnected:    c.wireConnected,
		ProxyReady:       c.proxyReady,
		HTTPProxy:        fmt.Sprintf("http://127.0.0.1:%d", c.httpPort),
		ServerKey:        c.serverKey,
		OutboundTag:      c.outbound.Tag,
		OutboundProtocol: c.outbound.Protocol,
		OutboundAddress:  c.outbound.Address,
		Version:          c.version.Load(),
		HeapMB:           int(ms.HeapAlloc / (1024 * 1024)),
		LastError:        c.lastError,
	}
}
