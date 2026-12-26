package main

import (
	"bufio"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	goruntime "runtime"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	core "github.com/v2fly/v2ray-core/v5"
	"github.com/v2fly/v2ray-core/v5/app/tun/singtun"
	v2net "github.com/v2fly/v2ray-core/v5/common/net"
	"github.com/v2fly/v2ray-core/v5/common/session"
	pb "github.com/v2fly/v2ray-core/v5/main/z/proto"
	"github.com/v2fly/v2ray-core/v5/main/z/rvstore"
	"github.com/v2fly/v2ray-core/v5/main/z/wire"
)

const (
	mobileVersion        = "rocket-mobile/1.0"
	mobilePrefsFileName  = "mobile.json"
	wireRetryInterval    = 5 * time.Second
	probeTimeout         = 2500 * time.Millisecond
	realProbeTimeout     = 4500 * time.Millisecond
	realProbeWorkers     = 6
	memStatsMinInterval  = 15 * time.Second
	logRingCapacity      = 200
	watchdogInitialDelay = 8 * time.Second
	watchdogInterval     = 90 * time.Second
	watchdogRetryDelay   = 1 * time.Second
	watchdogProbeTimeout = 4000 * time.Millisecond
)

var errReconnect = errors.New("reconnect requested")

type mobilePrefs struct {
	RouteMode        string `json:"route_mode,omitempty"`
	SelectedOutbound string `json:"selected_outbound,omitempty"`
	Machine          string `json:"machine,omitempty"`
	BlockQuic        bool   `json:"block_quic"`
	AutoFailover     bool   `json:"auto_failover"`
	LanShare         bool   `json:"lan_share"`
}

func defaultMobilePrefs() mobilePrefs {
	return mobilePrefs{
		RouteMode:    RouteModeBlacklist,
		Machine:      "android-mobile",
		BlockQuic:    true,
		AutoFailover: true,
		LanShare:     false,
	}
}

func mobilePrefsPath() string {
	return filepath.Join(rvstore.ConfigDir(), mobilePrefsFileName)
}

func loadMobilePrefs() mobilePrefs {
	p := defaultMobilePrefs()
	data, err := os.ReadFile(mobilePrefsPath())
	if err == nil && len(data) > 0 {
		_ = json.Unmarshal(data, &p)
	}
	p.RouteMode = normalizeRouteMode(p.RouteMode)
	p.SelectedOutbound = strings.TrimSpace(p.SelectedOutbound)
	p.Machine = strings.TrimSpace(p.Machine)
	if p.Machine == "" {
		p.Machine = "android-mobile"
	}
	return p
}

func saveMobilePrefs(p mobilePrefs) error {
	p.RouteMode = normalizeRouteMode(p.RouteMode)
	p.SelectedOutbound = strings.TrimSpace(p.SelectedOutbound)
	p.Machine = strings.TrimSpace(p.Machine)
	if p.Machine == "" {
		p.Machine = "android-mobile"
	}
	dir := rvstore.ConfigDir()
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	data, err := json.MarshalIndent(p, "", "  ")
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".mobile.json.*.tmp")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, mobilePrefsPath()); err != nil {
		return err
	}
	cleanup = false
	return nil
}

type logRing struct {
	mu    sync.Mutex
	lines []string
	cap   int
}

func newLogRing(capacity int) *logRing {
	return &logRing{cap: capacity, lines: make([]string, 0, capacity)}
}

func (r *logRing) addLine(line string) {
	line = strings.TrimRight(line, "\r\n")
	if line == "" {
		return
	}
	r.mu.Lock()
	if len(r.lines) >= r.cap {
		copy(r.lines, r.lines[1:])
		r.lines[len(r.lines)-1] = line
	} else {
		r.lines = append(r.lines, line)
	}
	r.mu.Unlock()
}

func (r *logRing) snapshot() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]string, len(r.lines))
	copy(out, r.lines)
	return out
}

func installLogTee(ring *logRing) func() {
	origStderr := os.Stderr
	r, w, err := os.Pipe()
	if err != nil {
		log.SetOutput(origStderr)
		return func() {}
	}
	os.Stderr = w
	log.SetOutput(w)
	done := make(chan struct{})
	go func() {
		defer close(done)
		br := bufio.NewReader(r)
		for {
			line, readErr := br.ReadString('\n')
			if len(line) > 0 {
				_, _ = origStderr.WriteString(line)
				ring.addLine(line)
			}
			if readErr != nil {
				if readErr != io.EOF {
					ring.addLine(readErr.Error())
				}
				return
			}
		}
	}()
	return func() {
		log.SetOutput(origStderr)
		os.Stderr = origStderr
		_ = w.Close()
		<-done
		_ = r.Close()
	}
}

type statusResponse struct {
	Running          bool           `json:"running"`
	Mode             string         `json:"mode"`
	Addr             string         `json:"addr"`
	HasToken         bool           `json:"has_token"`
	RouteMode        string         `json:"route_mode"`
	SelectedOutbound string         `json:"selected_outbound"`
	BlockQuic        bool           `json:"block_quic"`
	AutoFailover     bool           `json:"auto_failover"`
	LanShare         bool           `json:"lan_share"`
	FailoverOutbound string         `json:"failover_outbound"`
	LanSocksPort     int            `json:"lan_socks_port"`
	LanHTTPPort      int            `json:"lan_http_port"`
	WireConnected    bool           `json:"wire_connected"`
	TunActive        bool           `json:"tun_active"`
	ServerCount      int            `json:"server_count"`
	HealthyCount     int            `json:"healthy_count"`
	Version          int32          `json:"version"`
	ConnectedAtUnix  int64          `json:"connected_at_unix"`
	ActiveOutbound   string         `json:"active_outbound"`
	UploadBps        uint64         `json:"upload_bps"`
	DownloadBps      uint64         `json:"download_bps"`
	UploadBytes      uint64         `json:"upload_bytes"`
	DownloadBytes    uint64         `json:"download_bytes"`
	ActiveConns      int            `json:"active_conns"`
	HeapMB           int            `json:"heap_mb"`
	Goroutines       int            `json:"goroutines"`
	LastError        string         `json:"last_error"`
	DefaultAddr      string         `json:"default_addr"`
	Outbounds        []OutboundNode `json:"outbounds"`
	Mappings         []MappingItem  `json:"mappings"`
}

type configUpdateRequest struct {
	Mode             string  `json:"mode"`
	Addr             string  `json:"addr"`
	Token            string  `json:"token"`
	Sign             string  `json:"sign"`
	Machine          string  `json:"machine"`
	LocalJSON        *string `json:"local_json"`
	RouteMode        string  `json:"route_mode"`
	SelectedOutbound *string `json:"selected_outbound"`
	BlockQuic        *bool   `json:"block_quic"`
	AutoFailover     *bool   `json:"auto_failover"`
	LanShare         *bool   `json:"lan_share"`
}

type connectivityCheckResponse struct {
	CNOk           bool   `json:"cn_ok"`
	CNMs           int64  `json:"cn_ms"`
	ProxyOk        bool   `json:"proxy_ok"`
	ProxyMs        int64  `json:"proxy_ms"`
	ExitIP         string `json:"exit_ip"`
	ExitCountry    string `json:"exit_country"`
	ActiveOutbound string `json:"active_outbound"`
	Error          string `json:"error"`
}

type probeTarget struct {
	host   string
	path   string
	method string
}

type preparedRawInstance struct {
	key     string
	isOwner bool
	tunTag  string
	merged  string
}

type controller struct {
	store       *rvstore.Store
	ctrlPort    int
	ctrlToken   string
	defaultAddr string
	logs        *logRing
	stopRoot    context.CancelFunc
	waitConfig  bool

	applyMu    sync.Mutex
	instances  []*core.Instance
	appliedSig string

	stateMu          sync.RWMutex
	conn             rvstore.Connection
	prefs            mobilePrefs
	failoverOutbound string
	wireConnected    bool
	tunActive       bool
	ownerInst       *core.Instance
	tunInboundTag   string
	connectedAtUnix int64
	baseUpBytes     uint64
	baseDownBytes   uint64
	serverCount     int
	healthyCount    int
	version         atomic.Int32
	lastError       string
	lastConfigRes   *pb.GetConfigRes
	outbounds       []OutboundNode
	mappings        []MappingItem
	latencies       map[string]int64
	uploadBps       uint64
	downloadBps     uint64
	uploadBytes     uint64
	downloadBytes   uint64
	activeConns     int

	cachedHeapMB     atomic.Int64
	lastMemReadNano  atomic.Int64
	screenOn         atomic.Bool
	powerCh          chan struct{}
	watchdogCh       chan struct{}
	autoProbing      atomic.Bool
	hasInitialConfig atomic.Bool
	configReadyCh    chan struct{}
	reconnectCh      chan struct{}

	hostCacheMu  sync.Mutex
	hostCacheKey string
	hostCacheAt  time.Time
	hostCacheVal map[string][]string
}

func newController(store *rvstore.Store, ctrlPort int, ctrlToken string, logs *logRing, stopRoot context.CancelFunc, waitConfig bool) (*controller, error) {
	conn, err := store.LoadConnection()
	if err != nil {
		log.Printf("load connection failed, using default: %v", err)
		conn = rvstore.DefaultConnection()
	}
	prefs := loadMobilePrefs()
	c := &controller{
		store:         store,
		ctrlPort:      ctrlPort,
		ctrlToken:     ctrlToken,
		defaultAddr:   rvstore.DefaultConnection().ResolvedAddr(),
		logs:          logs,
		stopRoot:      stopRoot,
		waitConfig:    waitConfig,
		conn:          conn,
		prefs:         prefs,
		tunInboundTag: "tun-in",
		baseUpBytes:   singtun.UploadBytes.Load(),
		baseDownBytes: singtun.DownloadBytes.Load(),
		latencies:     make(map[string]int64),
		powerCh:       make(chan struct{}, 1),
		watchdogCh:    make(chan struct{}, 1),
		configReadyCh: make(chan struct{}, 1),
		reconnectCh:   make(chan struct{}, 1),
	}
	c.screenOn.Store(true)
	return c, nil
}

func (c *controller) notifyWatchdog() {
	if c.watchdogCh == nil {
		return
	}
	select {
	case c.watchdogCh <- struct{}{}:
	default:
	}
}

func (c *controller) triggerReconnect() {
	select {
	case c.reconnectCh <- struct{}{}:
	default:
	}
}

func (c *controller) startTrafficSampler(ctx context.Context) {
	go func() {
		prevUp := singtun.UploadBytes.Load()
		prevDown := singtun.DownloadBytes.Load()
		ticker := time.NewTicker(time.Second)
		tickerStopped := false
		defer func() {
			if !tickerStopped {
				ticker.Stop()
			}
		}()
		for {
			if !c.screenOn.Load() {
				if !tickerStopped {
					ticker.Stop()
					tickerStopped = true
				}
				c.stateMu.Lock()
				c.uploadBps = 0
				c.downloadBps = 0
				c.stateMu.Unlock()
				select {
				case <-ctx.Done():
					return
				case <-c.powerCh:
				}
				if c.screenOn.Load() {
					prevUp = singtun.UploadBytes.Load()
					prevDown = singtun.DownloadBytes.Load()
					ticker.Reset(time.Second)
					tickerStopped = false
				}
				continue
			}
			select {
			case <-ctx.Done():
				return
			case <-c.powerCh:
				continue
			case <-ticker.C:
				curUp := singtun.UploadBytes.Load()
				curDown := singtun.DownloadBytes.Load()
				var upBps, downBps uint64
				if curUp >= prevUp {
					upBps = curUp - prevUp
				}
				if curDown >= prevDown {
					downBps = curDown - prevDown
				}
				prevUp = curUp
				prevDown = curDown
				active := int(singtun.LiveTCP.Load()) + singtun.LiveUDP()
				c.stateMu.Lock()
				c.uploadBps = upBps
				c.downloadBps = downBps
				if curUp >= c.baseUpBytes {
					c.uploadBytes = curUp - c.baseUpBytes
				}
				if curDown >= c.baseDownBytes {
					c.downloadBytes = curDown - c.baseDownBytes
				}
				c.activeConns = active
				c.stateMu.Unlock()
			}
		}
	}()
}

func (c *controller) startControlServer(ctx context.Context) {
	if c.ctrlPort <= 0 {
		return
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/status", c.authMiddleware(c.handleStatus))
	mux.HandleFunc("/config", c.authMiddleware(c.handleConfig))
	mux.HandleFunc("/probe", c.authMiddleware(c.handleProbe))
	mux.HandleFunc("/check", c.authMiddleware(c.handleCheck))
	mux.HandleFunc("/reconnect", c.authMiddleware(c.handleReconnect))
	mux.HandleFunc("/power", c.authMiddleware(c.handlePower))
	mux.HandleFunc("/netchange", c.authMiddleware(c.handleNetChange))
	mux.HandleFunc("/logs", c.authMiddleware(c.handleLogs))
	mux.HandleFunc("/stop", c.authMiddleware(c.handleStop))

	addr := fmt.Sprintf("127.0.0.1:%d", c.ctrlPort)
	srv := &http.Server{
		Addr:              addr,
		Handler:           mux,
		ReadHeaderTimeout: 5 * time.Second,
	}
	go func() {
		ln, err := net.Listen("tcp", addr)
		if err != nil {
			c.setError(fmt.Sprintf("control server listen failed: %v", err))
			log.Printf("control server listen failed: %v", err)
			return
		}
		log.Printf("control server listening on http://%s", addr)
		if err := srv.Serve(ln); err != nil && err != http.ErrServerClosed {
			c.setError(fmt.Sprintf("control server failed: %v", err))
			log.Printf("control server failed: %v", err)
		}
	}()
	go func() {
		<-ctx.Done()
		sctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = srv.Shutdown(sctx)
	}()
}

func (c *controller) authMiddleware(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if c.ctrlToken == "" {
			http.Error(w, "control token not configured", http.StatusUnauthorized)
			return
		}
		auth := r.Header.Get("Authorization")
		const prefix = "Bearer "
		if !strings.HasPrefix(auth, prefix) {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		got := strings.TrimPrefix(auth, prefix)
		if subtle.ConstantTimeCompare([]byte(got), []byte(c.ctrlToken)) != 1 {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		next(w, r)
	}
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func (c *controller) handleStatus(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	writeJSON(w, http.StatusOK, c.snapshot())
}

func (c *controller) handleLogs(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"lines": c.logs.snapshot()})
}

func (c *controller) handleReconnect(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	c.triggerReconnect()
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (c *controller) handlePower(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		ScreenOn *bool `json:"screen_on"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	if req.ScreenOn == nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "missing screen_on"})
		return
	}
	c.screenOn.Store(*req.ScreenOn)
	if c.powerCh != nil {
		select {
		case c.powerCh <- struct{}{}:
		default:
		}
	}
	c.notifyWatchdog()
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (c *controller) handleNetChange(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	flushOutboundDNSCache()
	c.hostCacheMu.Lock()
	c.hostCacheKey = ""
	c.hostCacheAt = time.Time{}
	c.hostCacheVal = nil
	c.hostCacheMu.Unlock()

	c.stateMu.RLock()
	lastCfg := c.lastConfigRes
	mode := c.conn.EffectiveMode()
	c.stateMu.RUnlock()

	if lastCfg != nil && len(lastCfg.Config) > 0 {
		go func(items []*pb.ConfigItem) {
			warmCtx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
			defer cancel()
			resolveOutboundHosts(warmCtx, items)
		}(lastCfg.Config)
	}
	if mode == "remote" {
		c.triggerReconnect()
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (c *controller) handleStop(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
	go func() {
		time.Sleep(50 * time.Millisecond)
		c.stopRoot()
	}()
}

func (c *controller) handleProbe(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	latencies := c.probeOutbounds(r.Context())
	writeJSON(w, http.StatusOK, map[string]any{"latencies": latencies})
}

func (c *controller) handleCheck(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	res := c.runConnectivityCheck(r.Context())
	writeJSON(w, http.StatusOK, res)
}

func (c *controller) runConnectivityCheck(ctx context.Context) connectivityCheckResponse {
	c.stateMu.RLock()
	inst := c.ownerInst
	tunTag := c.tunInboundTag
	failover := ""
	if c.prefs.SelectedOutbound == "" {
		failover = c.failoverOutbound
	}
	activeOut := resolveEffectiveOutbound(c.prefs.SelectedOutbound, failover, c.outbounds)
	c.stateMu.RUnlock()

	if tunTag == "" {
		tunTag = "tun-in"
	}
	if inst == nil {
		return connectivityCheckResponse{
			CNOk:           false,
			CNMs:           -1,
			ProxyOk:        false,
			ProxyMs:        -1,
			ActiveOutbound: activeOut,
			Error:          "隧道尚未就绪",
		}
	}

	cnTargets := []probeTarget{
		{host: "connectivitycheck.platform.hicloud.com", path: "/generate_204", method: "GET"},
		{host: "www.baidu.com", path: "/", method: "HEAD"},
	}
	proxyTargets := []probeTarget{
		{host: "www.gstatic.com", path: "/generate_204", method: "GET"},
		{host: "cp.cloudflare.com", path: "/generate_204", method: "GET"},
	}

	var cnOk, proxyOk bool
	var cnMs, proxyMs int64 = -1, -1
	var exitIP, exitCountry string
	var wg sync.WaitGroup
	wg.Add(3)
	go func() {
		defer wg.Done()
		cnOk, cnMs = checkHTTPThroughCore(ctx, inst, tunTag, cnTargets)
	}()
	go func() {
		defer wg.Done()
		proxyOk, proxyMs = checkHTTPThroughCore(ctx, inst, tunTag, proxyTargets)
	}()
	go func() {
		defer wg.Done()
		exitIP, exitCountry = fetchExitTraceThroughCore(ctx, inst, tunTag)
	}()
	wg.Wait()

	return connectivityCheckResponse{
		CNOk:           cnOk,
		CNMs:           cnMs,
		ProxyOk:        proxyOk,
		ProxyMs:        proxyMs,
		ExitIP:         exitIP,
		ExitCountry:    exitCountry,
		ActiveOutbound: activeOut,
	}
}

func fetchExitTraceThroughCore(ctx context.Context, inst *core.Instance, tunTag string) (string, string) {
	hosts := []string{"cp.cloudflare.com", "www.cloudflare.com"}
	for _, host := range hosts {
		if ctx.Err() != nil {
			return "", ""
		}
		if ip, loc := dialCloudflareTrace(ctx, inst, tunTag, host); ip != "" || loc != "" {
			return ip, loc
		}
	}
	return "", ""
}

func dialCloudflareTrace(parent context.Context, inst *core.Instance, tunTag, host string) (string, string) {
	dialCtx, cancel := context.WithTimeout(parent, 3500*time.Millisecond)
	defer cancel()
	dialCtx = session.ContextWithInbound(dialCtx, &session.Inbound{Tag: tunTag})
	conn, err := core.Dial(dialCtx, inst, v2net.TCPDestination(v2net.DomainAddress(host), 80))
	if err != nil {
		return "", ""
	}
	defer func() { _ = conn.Close() }()
	if dl, ok := dialCtx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	} else {
		_ = conn.SetDeadline(time.Now().Add(3500 * time.Millisecond))
	}

	req, err := http.NewRequestWithContext(dialCtx, http.MethodGet, fmt.Sprintf("http://%s/cdn-cgi/trace", host), nil)
	if err != nil {
		return "", ""
	}
	req.Host = host
	req.Header.Set("User-Agent", "RocketMobile/1.0")
	req.Close = true
	if err := req.Write(conn); err != nil {
		return "", ""
	}
	resp, err := http.ReadResponse(bufio.NewReader(conn), req)
	if err != nil {
		return "", ""
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return "", ""
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 8192))
	if err != nil && len(body) == 0 {
		return "", ""
	}
	return parseCloudflareTrace(string(body))
}

func parseCloudflareTrace(body string) (ip string, country string) {
	for _, line := range strings.Split(body, "\n") {
		line = strings.TrimSpace(line)
		if k, v, ok := strings.Cut(line, "="); ok {
			switch strings.TrimSpace(k) {
			case "ip":
				ip = strings.TrimSpace(v)
			case "loc":
				country = strings.TrimSpace(v)
			}
		}
	}
	return ip, country
}

func checkHTTPThroughCore(ctx context.Context, inst *core.Instance, tunTag string, targets []probeTarget) (bool, int64) {
	for _, t := range targets {
		if ctx.Err() != nil {
			return false, -1
		}
		ok, ms := dialHTTPProbe(ctx, inst, tunTag, t)
		if ok {
			return true, ms
		}
	}
	return false, -1
}

func dialHTTPProbe(parent context.Context, inst *core.Instance, tunTag string, t probeTarget) (bool, int64) {
	dialCtx, cancel := context.WithTimeout(parent, 3500*time.Millisecond)
	defer cancel()
	dialCtx = session.ContextWithInbound(dialCtx, &session.Inbound{Tag: tunTag})
	start := time.Now()
	conn, err := core.Dial(dialCtx, inst, v2net.TCPDestination(v2net.DomainAddress(t.host), 80))
	if err != nil {
		return false, -1
	}
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(3500 * time.Millisecond))
	req := fmt.Sprintf("%s %s HTTP/1.1\r\nHost: %s\r\nUser-Agent: RocketMobile/1.0\r\nConnection: close\r\n\r\n", t.method, t.path, t.host)
	if _, err := io.WriteString(conn, req); err != nil {
		return false, -1
	}
	line, err := bufio.NewReader(conn).ReadString('\n')
	if err != nil {
		return false, -1
	}
	line = strings.TrimSpace(line)
	if !strings.HasPrefix(line, "HTTP/1.") {
		return false, -1
	}
	parts := strings.SplitN(line, " ", 3)
	if len(parts) < 2 || (!strings.HasPrefix(parts[1], "2") && !strings.HasPrefix(parts[1], "3")) {
		return false, -1
	}
	ms := time.Since(start).Milliseconds()
	if ms < 1 {
		ms = 1
	}
	return true, ms
}

func (c *controller) autoProbeIfUnprobed() {
	if !c.autoProbing.CompareAndSwap(false, true) {
		return
	}
	defer c.autoProbing.Store(false)
	c.stateMu.RLock()
	need := false
	for _, n := range c.outbounds {
		if n.Tag != "" && n.Address != "" && n.Port > 0 && c.latencies[n.Tag] == 0 {
			need = true
			break
		}
	}
	c.stateMu.RUnlock()
	if !need {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	defer cancel()
	c.probeOutbounds(ctx)
}

func (c *controller) probeOutbounds(ctx context.Context) map[string]int64 {
	c.stateMu.RLock()
	nodes := append([]OutboundNode(nil), c.outbounds...)
	ownerInst := c.ownerInst
	c.stateMu.RUnlock()

	results := make(map[string]int64, len(nodes))
	if len(nodes) == 0 {
		return results
	}

	var mu sync.Mutex
	var wg sync.WaitGroup
	var sem chan struct{}
	if ownerInst != nil {
		sem = make(chan struct{}, realProbeWorkers)
	}
	for _, n := range nodes {
		if n.Tag == "" || n.Address == "" || n.Port <= 0 {
			continue
		}
		node := n
		wg.Add(1)
		go func() {
			defer wg.Done()
			if sem != nil {
				select {
				case sem <- struct{}{}:
					defer func() { <-sem }()
				case <-ctx.Done():
					mu.Lock()
					results[node.Tag] = -1
					mu.Unlock()
					return
				}
				ms := probeNodeThroughCore(ctx, ownerInst, node.Tag)
				mu.Lock()
				results[node.Tag] = ms
				mu.Unlock()
				return
			}
			addr := net.JoinHostPort(node.Address, fmt.Sprintf("%d", node.Port))
			d := net.Dialer{Timeout: probeTimeout}
			start := time.Now()
			conn, err := d.DialContext(ctx, "tcp", addr)
			var ms int64 = -1
			if err == nil {
				_ = conn.Close()
				ms = time.Since(start).Milliseconds()
				if ms < 1 {
					ms = 1
				}
			}
			mu.Lock()
			results[node.Tag] = ms
			mu.Unlock()
		}()
	}
	wg.Wait()

	c.stateMu.Lock()
	for tag, ms := range results {
		c.latencies[tag] = ms
	}
	c.stateMu.Unlock()
	return results
}

func probeNodeThroughCore(ctx context.Context, inst *core.Instance, nodeTag string) int64 {
	targets := []probeTarget{
		{host: "cp.cloudflare.com", path: "/generate_204", method: "GET"},
		{host: "www.gstatic.com", path: "/generate_204", method: "GET"},
	}
	for _, t := range targets {
		if ctx.Err() != nil {
			return -1
		}
		if ms := probeTargetThroughCore(ctx, inst, nodeTag, t); ms > 0 {
			return ms
		}
	}
	return -1
}

func probeTargetThroughCore(parent context.Context, inst *core.Instance, nodeTag string, t probeTarget) int64 {
	probeCtx, cancel := context.WithTimeout(parent, realProbeTimeout)
	defer cancel()
	probeCtx = session.SetForcedOutboundTagToContext(probeCtx, nodeTag)

	conn, err := core.Dial(probeCtx, inst, v2net.TCPDestination(v2net.DomainAddress(t.host), 80))
	if err != nil {
		return -1
	}
	defer func() { _ = conn.Close() }()

	if dl, ok := probeCtx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	} else {
		_ = conn.SetDeadline(time.Now().Add(realProbeTimeout))
	}

	br := bufio.NewReader(conn)
	var minMs int64 = -1
	conns := []string{"keep-alive", "close"}
	for i, connHdr := range conns {
		start := time.Now()
		req := fmt.Sprintf("%s %s HTTP/1.1\r\nHost: %s\r\nUser-Agent: RocketMobile/1.0\r\nConnection: %s\r\n\r\n", t.method, t.path, t.host, connHdr)
		if _, err := io.WriteString(conn, req); err != nil {
			break
		}
		statusLine, err := br.ReadString('\n')
		if err != nil {
			break
		}
		statusLine = strings.TrimSpace(statusLine)
		if !strings.HasPrefix(statusLine, "HTTP/1.") {
			break
		}
		parts := strings.SplitN(statusLine, " ", 3)
		if len(parts) < 2 || (!strings.HasPrefix(parts[1], "2") && !strings.HasPrefix(parts[1], "3")) {
			break
		}
		ms := time.Since(start).Milliseconds()
		if ms < 1 {
			ms = 1
		}
		if minMs < 0 || ms < minMs {
			minMs = ms
		}
		if i == 0 {
			// Drain response headers so the second keep-alive request aligns cleanly.
			hasBody := false
			for {
				hline, err := br.ReadString('\n')
				if err != nil {
					return minMs
				}
				hline = strings.TrimSpace(hline)
				if hline == "" {
					break
				}
				lower := strings.ToLower(hline)
				if strings.HasPrefix(lower, "content-length:") {
					val := strings.TrimSpace(strings.TrimPrefix(lower, "content-length:"))
					if val != "" && val != "0" {
						hasBody = true
					}
				} else if strings.HasPrefix(lower, "transfer-encoding:") {
					hasBody = true
				}
			}
			if hasBody || (parts[1] != "204" && parts[1] != "304") {
				// Avoid stalling on an unexpected body before the second request.
				return minMs
			}
		}
	}
	return minMs
}

func (c *controller) handleConfig(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req configUpdateRequest
	if err := json.NewDecoder(io.LimitReader(r.Body, 4<<20)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": err.Error()})
		return
	}

	c.stateMu.Lock()
	conn := c.conn
	prefs := c.prefs
	prevMode := conn.EffectiveMode()
	prevAddr := conn.ResolvedAddr()
	prevToken := conn.Token
	prevSign := conn.Sign
	prevMachine := prefs.Machine
	prevLocal := conn.LocalConfig
	prevRouteMode := prefs.RouteMode
	prevSelected := prefs.SelectedOutbound
	prevBlockQuic := prefs.BlockQuic
	prevAutoFailover := prefs.AutoFailover
	prevLanShare := prefs.LanShare
	prevFailover := c.failoverOutbound

	if strings.TrimSpace(req.Mode) != "" {
		conn.Mode = strings.ToLower(strings.TrimSpace(req.Mode))
	}
	if strings.TrimSpace(req.Addr) != "" {
		newAddr := strings.TrimSpace(req.Addr)
		updated := false
		for i := range conn.Presets {
			if conn.Presets[i].Name == conn.Active {
				conn.Presets[i].URL = newAddr
				updated = true
				break
			}
		}
		if !updated {
			conn.Presets = []rvstore.AddressPreset{{Name: "mobile", URL: newAddr}}
			conn.Active = "mobile"
		}
		if wire.IsWSS(newAddr) && (conn.TLS.Mode == "" || conn.TLS.Mode == "off") {
			conn.TLS.Mode = "embed"
		}
	}
	if req.Token != "" {
		conn.Token = req.Token
	}
	if req.Sign != "" {
		conn.Sign = req.Sign
	}
	if req.LocalJSON != nil {
		conn.LocalConfig = *req.LocalJSON
	}
	if strings.TrimSpace(req.Machine) != "" {
		prefs.Machine = strings.TrimSpace(req.Machine)
	}
	if strings.TrimSpace(req.RouteMode) != "" {
		prefs.RouteMode = normalizeRouteMode(req.RouteMode)
	}
	if req.SelectedOutbound != nil {
		prefs.SelectedOutbound = strings.TrimSpace(*req.SelectedOutbound)
	}
	if req.BlockQuic != nil {
		prefs.BlockQuic = *req.BlockQuic
	}
	if req.AutoFailover != nil {
		prefs.AutoFailover = *req.AutoFailover
	}
	if req.LanShare != nil {
		prefs.LanShare = *req.LanShare
	}
	c.stateMu.Unlock()

	if err := conn.Validate(); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	if c.store != nil {
		if err := c.store.SaveConnection(conn); err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": err.Error()})
			return
		}
	}
	if err := saveMobilePrefs(prefs); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": err.Error()})
		return
	}

	c.stateMu.Lock()
	c.conn = conn
	c.prefs = prefs
	if !prefs.AutoFailover || (req.SelectedOutbound != nil && strings.TrimSpace(*req.SelectedOutbound) != "") {
		c.failoverOutbound = ""
	}
	tunActive := c.tunActive
	lastCfg := c.lastConfigRes
	c.stateMu.Unlock()
	c.notifyWatchdog()

	if c.waitConfig && c.hasInitialConfig.CompareAndSwap(false, true) {
		select {
		case c.configReadyCh <- struct{}{}:
		default:
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})
		return
	}

	routingChanged := prefs.RouteMode != prevRouteMode ||
		prefs.SelectedOutbound != prevSelected ||
		prefs.BlockQuic != prevBlockQuic ||
		prefs.LanShare != prevLanShare ||
		(prevAutoFailover && !prefs.AutoFailover && prevFailover != "")
	connChanged := conn.EffectiveMode() != prevMode ||
		conn.ResolvedAddr() != prevAddr ||
		conn.Token != prevToken ||
		conn.Sign != prevSign ||
		prefs.Machine != prevMachine ||
		conn.LocalConfig != prevLocal

	if conn.EffectiveMode() == "local" {
		c.setWireConnected(false)
		if connChanged || routingChanged {
			c.triggerReconnect()
		}
	} else {
		if tunActive && routingChanged && lastCfg != nil && !connChanged {
			if err := c.applyConfigRes(lastCfg); err != nil {
				c.setError(err.Error())
				log.Printf("reload routing config failed: %v", err)
				writeJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": err.Error()})
				return
			}
		}
		if connChanged {
			c.triggerReconnect()
		}
	}

	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (c *controller) run(ctx context.Context) {
	if c.waitConfig {
		select {
		case <-ctx.Done():
			return
		case <-c.configReadyCh:
		}
	}
	c.startupFromCache()

	for {
		if ctx.Err() != nil {
			return
		}
		c.stateMu.RLock()
		conn := c.conn
		prefs := c.prefs
		c.stateMu.RUnlock()

		if conn.EffectiveMode() == "local" {
			c.setWireConnected(false)
			if strings.TrimSpace(conn.LocalConfig) != "" {
				if err := c.applyLocalConfig(conn.LocalConfig); err != nil {
					c.setError(err.Error())
					log.Printf("apply local config failed: %v", err)
				}
			}
			select {
			case <-ctx.Done():
				return
			case <-c.reconnectCh:
			}
			continue
		}

		if !conn.IsComplete() {
			c.setWireConnected(false)
			c.setError("missing Rocket address or token")
			select {
			case <-ctx.Done():
				return
			case <-c.reconnectCh:
			case <-time.After(wireRetryInterval):
			}
			continue
		}

		err := c.connectAndServeOnce(ctx, conn, prefs.Machine)
		c.setWireConnected(false)
		if ctx.Err() != nil {
			return
		}
		if errors.Is(err, errReconnect) {
			log.Printf("reconnecting wire immediately")
			continue
		}
		if err != nil {
			if !c.isTunActive() {
				c.setError(err.Error())
			}
			log.Printf("wire disconnected: %v", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-c.reconnectCh:
		case <-time.After(wireRetryInterval):
		}
	}
}

func (c *controller) startupFromCache() {
	c.stateMu.RLock()
	conn := c.conn
	c.stateMu.RUnlock()

	if conn.EffectiveMode() == "local" {
		// 主循环首轮会直接执行 applyLocalConfig，避免冷启动重复构建两次实例。
		return
	}

	cached, err := c.store.LoadConfigCache()
	if err != nil || cached == nil || cached.Config == nil || len(cached.Config.Config) == 0 {
		return
	}
	if err := c.applyConfigRes(cached.Config); err != nil {
		c.setError(err.Error())
		log.Printf("startup cached config failed: %v", err)
		return
	}
	log.Printf("started from cached config version=%d", cached.Config.Version)
}

func (c *controller) connectAndServeOnce(ctx context.Context, conn rvstore.Connection, machine string) error {
	addr := conn.ResolvedAddr()
	tlsCfg, err := conn.WireTLS()
	if err != nil {
		return fmt.Errorf("tls setup: %w", err)
	}
	dialCtx, cancelDial := context.WithTimeout(ctx, 20*time.Second)
	client, err := wire.DialContext(dialCtx, addr, conn.Token, conn.Sign, tlsCfg, nil)
	cancelDial()
	if err != nil {
		return fmt.Errorf("wire dial: %w", err)
	}
	defer client.Close()

	client.SetPushHandlers(
		func(payload *wire.ConfigPayload) {
			if payload == nil || !payload.Ok {
				if payload != nil && payload.Msg != "" {
					c.setError(payload.Msg)
				}
				return
			}
			res := payload.ToGetConfigRes()
			if err := c.store.SaveConfigCache(res, conn.Token); err != nil {
				log.Printf("save config cache failed: %v", err)
			}
			if err := c.applyConfigRes(res); err != nil {
				c.setError(err.Error())
				log.Printf("apply pushed config failed: %v", err)
			} else {
				c.clearError()
			}
		},
		nil,
		nil,
		nil,
	)
	client.Start()

	helloCtx, cancelHello := context.WithTimeout(ctx, 20*time.Second)
	payload, err := client.Hello(helloCtx, machine)
	cancelHello()
	if err != nil {
		return fmt.Errorf("wire hello: %w", err)
	}
	c.setWireConnected(true)
	res := payload.ToGetConfigRes()
	if err := c.store.SaveConfigCache(res, conn.Token); err != nil {
		log.Printf("save config cache failed: %v", err)
	}
	if err := c.applyConfigRes(res); err != nil {
		c.setError(err.Error())
		log.Printf("apply initial config failed: %v", err)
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
		return ctx.Err()
	case <-c.reconnectCh:
		return errReconnect
	case err := <-waitCh:
		return err
	}
}

func (c *controller) applyLocalConfig(rawJSON string) error {
	if strings.TrimSpace(rawJSON) == "" {
		return fmt.Errorf("empty local_json")
	}
	res := &pb.GetConfigRes{
		Version: 1,
		Config: []*pb.ConfigItem{
			{Key: "local", Config: rawJSON, Version: 1},
		},
	}
	return c.applyConfigRes(res)
}

func selectTunOwnerKey(items []*pb.ConfigItem) string {
	firstKey := ""
	for _, item := range items {
		if item == nil || strings.TrimSpace(item.Config) == "" {
			continue
		}
		if firstKey == "" {
			firstKey = item.Key
		}
		if hasRemoteProxyOutbound(item.Config) {
			return item.Key
		}
	}
	return firstKey
}

func buildApplySignature(res *pb.GetConfigRes, routeMode, effectiveSelected string, blockQuic, lanShare bool) string {
	if res == nil {
		return ""
	}
	h := sha256.New()
	_, _ = fmt.Fprintf(h, "v=%d|mode=%s|sel=%s|quic=%t|lan=%t|", res.GetVersion(), routeMode, effectiveSelected, blockQuic, lanShare)
	for _, item := range res.GetConfig() {
		if item == nil || strings.TrimSpace(item.GetConfig()) == "" {
			continue
		}
		_, _ = fmt.Fprintf(h, "%s:%s|", item.GetKey(), item.GetConfig())
	}
	return hex.EncodeToString(h.Sum(nil))
}

func (c *controller) resolveOutboundHostsCached(items []*pb.ConfigItem) map[string][]string {
	var domains []string
	seen := make(map[string]struct{})
	for _, item := range items {
		if item == nil || strings.TrimSpace(item.Config) == "" {
			continue
		}
		var doc map[string]any
		if json.Unmarshal([]byte(item.Config), &doc) != nil || doc == nil {
			continue
		}
		for _, node := range stripSockoptAndExtractNodes(doc) {
			addr := strings.TrimSpace(node.Address)
			if addr == "" || net.ParseIP(addr) != nil {
				continue
			}
			if _, ok := seen[addr]; !ok {
				seen[addr] = struct{}{}
				domains = append(domains, addr)
			}
		}
	}
	if len(domains) == 0 {
		return nil
	}
	sort.Strings(domains)
	cacheKey := strings.Join(domains, "|")

	c.hostCacheMu.Lock()
	if c.hostCacheKey == cacheKey && time.Since(c.hostCacheAt) < 5*time.Minute {
		cached := c.hostCacheVal
		c.hostCacheMu.Unlock()
		return cached
	}
	c.hostCacheMu.Unlock()

	resolveCtx, cancelResolve := context.WithTimeout(context.Background(), 4*time.Second)
	resolved := resolveOutboundHosts(resolveCtx, items)
	cancelResolve()

	c.hostCacheMu.Lock()
	c.hostCacheKey = cacheKey
	c.hostCacheAt = time.Now()
	c.hostCacheVal = resolved
	c.hostCacheMu.Unlock()
	return resolved
}

func (c *controller) applyConfigRes(res *pb.GetConfigRes) error {
	if res == nil || len(res.Config) == 0 {
		return fmt.Errorf("empty server config list")
	}

	c.applyMu.Lock()
	defer c.applyMu.Unlock()

	c.stateMu.RLock()
	routeMode := c.prefs.RouteMode
	selectedOutbound := c.prefs.SelectedOutbound
	failoverOutbound := c.failoverOutbound
	blockQuic := c.prefs.BlockQuic
	lanShare := c.prefs.LanShare
	c.stateMu.RUnlock()

	effectiveSelected := strings.TrimSpace(selectedOutbound)
	if effectiveSelected == "" {
		effectiveSelected = strings.TrimSpace(failoverOutbound)
	}

	sig := buildApplySignature(res, routeMode, effectiveSelected, blockQuic, lanShare)
	if sig != "" && sig == c.appliedSig && len(c.instances) > 0 {
		c.clearError()
		return nil
	}

	ownerKey := selectTunOwnerKey(res.Config)
	if ownerKey == "" {
		return fmt.Errorf("no non-empty server config items")
	}

	preResolvedHosts := c.resolveOutboundHostsCached(res.Config)

	prepared := make([]preparedRawInstance, 0, len(res.Config))
	var allNodes []OutboundNode
	var allMappings []MappingItem
	var firstErr error

	opts := MobileOptions{
		BlockQuic:        blockQuic,
		LanShare:         lanShare,
		PreResolvedHosts: preResolvedHosts,
	}

	for _, item := range res.Config {
		if item == nil || strings.TrimSpace(item.Config) == "" {
			continue
		}
		isOwner := item.Key == ownerKey
		merged, nodes, mappings, err := PrepareMobileServerJSONWithOptions(item.Config, isOwner, routeMode, effectiveSelected, opts)
		if err != nil {
			firstErr = fmt.Errorf("prepare %s: %w", item.Key, err)
			log.Printf("prepare %s failed: %v", item.Key, err)
			continue
		}
		for i := range nodes {
			nodes[i].ServerKey = item.Key
		}
		allNodes = append(allNodes, nodes...)
		allMappings = append(allMappings, mappings...)
		tunTag := "tun-in"
		if isOwner {
			var mergedDoc map[string]any
			if json.Unmarshal([]byte(merged), &mergedDoc) == nil && mergedDoc != nil {
				tunTag = tunTagFromDoc(mergedDoc)
			}
		}
		prepared = append(prepared, preparedRawInstance{
			key:     item.Key,
			isOwner: isOwner,
			tunTag:  tunTag,
			merged:  merged,
		})
	}

	if len(prepared) == 0 {
		if firstErr != nil {
			return firstErr
		}
		return fmt.Errorf("no valid server configs")
	}

	// Phase 1 (Zero-downtime build): Decode and instantiate new core.Instance objects
	// while old instances + tun0 continue serving traffic, since TUN fd is only acquired in Start().
	type builtInstance struct {
		key     string
		isOwner bool
		tunTag  string
		inst    *core.Instance
	}
	built := make([]builtInstance, 0, len(prepared))
	for _, p := range prepared {
		v2Cfg, err := core.LoadConfig(core.FormatJSON, []byte(p.merged))
		if err != nil {
			firstErr = fmt.Errorf("load %s: %w", p.key, err)
			log.Printf("load %s failed: %v", p.key, err)
			continue
		}
		inst, err := core.New(v2Cfg)
		if err != nil {
			firstErr = fmt.Errorf("create %s: %w", p.key, err)
			log.Printf("create instance %s failed: %v", p.key, err)
			continue
		}
		built = append(built, builtInstance{
			key:     p.key,
			isOwner: p.isOwner,
			tunTag:  p.tunTag,
			inst:    inst,
		})
	}
	if len(built) == 0 {
		if firstErr != nil {
			return firstErr
		}
		return fmt.Errorf("no valid server configs")
	}

	c.stateMu.Lock()
	c.ownerInst = nil
	c.stateMu.Unlock()

	// Phase 2 (Sub-15ms handoff): Close old instances so old TUN releases its dup'd fd,
	// then immediately start the pre-built instances.
	if len(c.instances) > 0 {
		for _, old := range c.instances {
			if old != nil {
				_ = old.Close()
			}
		}
		c.instances = nil
		c.appliedSig = ""
	}

	started := make([]*core.Instance, 0, len(built))
	healthy := 0
	tunActive := false
	var ownerInst *core.Instance
	tunTag := "tun-in"
	for _, b := range built {
		if err := b.inst.Start(); err != nil {
			_ = b.inst.Close()
			firstErr = fmt.Errorf("start %s: %w", b.key, err)
			log.Printf("start instance %s failed: %v", b.key, err)
			continue
		}
		started = append(started, b.inst)
		healthy++
		if b.isOwner {
			tunActive = true
			ownerInst = b.inst
			if b.tunTag != "" {
				tunTag = b.tunTag
			}
		}
	}

	c.instances = started
	if len(started) > 0 {
		c.appliedSig = sig
	}
	c.version.Store(res.Version)

	c.stateMu.Lock()
	c.lastConfigRes = res
	c.serverCount = len(prepared)
	c.healthyCount = healthy
	c.tunActive = tunActive
	c.ownerInst = ownerInst
	c.tunInboundTag = tunTag
	if tunActive && c.connectedAtUnix == 0 {
		c.connectedAtUnix = time.Now().Unix()
	} else if !tunActive {
		c.connectedAtUnix = 0
	}
	c.outbounds = allNodes
	c.mappings = allMappings
	if c.failoverOutbound != "" {
		found := false
		for _, n := range allNodes {
			if n.Tag == c.failoverOutbound {
				found = true
				break
			}
		}
		if !found {
			c.failoverOutbound = ""
		}
	}
	if healthy > 0 {
		c.lastError = ""
	} else if firstErr != nil {
		c.lastError = firstErr.Error()
	}
	c.stateMu.Unlock()
	c.notifyWatchdog()

	if healthy == 0 && firstErr != nil {
		return firstErr
	}
	log.Printf("applied configs: servers=%d healthy=%d tun_active=%t mode=%s selected=%q failover=%q block_quic=%t lan_share=%t ver=%d",
		len(prepared), healthy, tunActive, routeMode, selectedOutbound, effectiveSelected, blockQuic, lanShare, res.Version)
	if tunActive && len(allNodes) > 0 {
		go c.autoProbeIfUnprobed()
	}
	go goruntime.GC()
	return nil
}

func (c *controller) shutdown() {
	c.applyMu.Lock()
	defer c.applyMu.Unlock()
	c.stateMu.Lock()
	c.ownerInst = nil
	c.tunActive = false
	c.connectedAtUnix = 0
	c.healthyCount = 0
	c.stateMu.Unlock()
	c.notifyWatchdog()
	for _, inst := range c.instances {
		if inst != nil {
			_ = inst.Close()
		}
	}
	c.instances = nil
	c.appliedSig = ""
}

func (c *controller) watchdogEligible() bool {
	if !c.screenOn.Load() {
		return false
	}
	c.stateMu.RLock()
	defer c.stateMu.RUnlock()
	return c.tunActive &&
		c.ownerInst != nil &&
		c.prefs.AutoFailover &&
		strings.TrimSpace(c.prefs.SelectedOutbound) == "" &&
		len(c.outbounds) >= 2
}

func (c *controller) startHealthWatchdog(ctx context.Context) {
	go func() {
		var timer *time.Timer
		stopTimer := func() {
			if timer != nil {
				if !timer.Stop() {
					select {
					case <-timer.C:
					default:
					}
				}
				timer = nil
			}
		}
		defer stopTimer()

		firstCheck := true
		for {
			if !c.watchdogEligible() {
				stopTimer()
				firstCheck = true
				select {
				case <-ctx.Done():
					return
				case <-c.watchdogCh:
				}
				continue
			}

			wait := watchdogInterval
			if firstCheck {
				wait = watchdogInitialDelay
			}
			stopTimer()
			timer = time.NewTimer(wait)

			select {
			case <-ctx.Done():
				return
			case <-c.watchdogCh:
				continue
			case <-timer.C:
				timer = nil
			}

			if !c.watchdogEligible() {
				firstCheck = true
				continue
			}
			firstCheck = false
			c.runHealthWatchdogCheck(ctx)
		}
	}()
}

func (c *controller) runHealthWatchdogCheck(ctx context.Context) {
	c.stateMu.RLock()
	inst := c.ownerInst
	currentTag := resolveEffectiveOutbound("", c.failoverOutbound, c.outbounds)
	currentFailover := c.failoverOutbound
	nodes := append([]OutboundNode(nil), c.outbounds...)
	eligible := c.tunActive && c.prefs.AutoFailover && strings.TrimSpace(c.prefs.SelectedOutbound) == "" && len(nodes) >= 2
	c.stateMu.RUnlock()

	if !eligible || inst == nil || currentTag == "" {
		return
	}

	target := probeTarget{host: "www.gstatic.com", path: "/generate_204", method: "GET"}
	if ms := probeNodeHTTP204ThroughCore(ctx, inst, currentTag, target, watchdogProbeTimeout); ms > 0 {
		return
	}

	select {
	case <-ctx.Done():
		return
	case <-time.After(watchdogRetryDelay):
	}
	if !c.watchdogEligible() {
		return
	}
	if ms := probeNodeHTTP204ThroughCore(ctx, inst, currentTag, target, watchdogProbeTimeout); ms > 0 {
		return
	}

	candidates := make([]OutboundNode, 0, len(nodes))
	for _, n := range nodes {
		if n.Tag == "" || n.Tag == currentTag {
			continue
		}
		if _, local := localOutboundProtocols[strings.ToLower(strings.TrimSpace(n.Protocol))]; local {
			continue
		}
		candidates = append(candidates, n)
	}
	if len(candidates) == 0 {
		return
	}

	sem := make(chan struct{}, realProbeWorkers)
	var wg sync.WaitGroup
	var mu sync.Mutex
	bestTag := ""
	var bestMs int64 = -1

	for _, n := range candidates {
		node := n
		wg.Add(1)
		go func() {
			defer wg.Done()
			select {
			case sem <- struct{}{}:
				defer func() { <-sem }()
			case <-ctx.Done():
				return
			}
			ms := probeNodeHTTP204ThroughCore(ctx, inst, node.Tag, target, watchdogProbeTimeout)
			if ms <= 0 {
				return
			}
			mu.Lock()
			if bestMs < 0 || ms < bestMs {
				bestMs = ms
				bestTag = node.Tag
			}
			mu.Unlock()
		}()
	}
	wg.Wait()

	if ctx.Err() != nil {
		return
	}
	if bestTag == "" {
		log.Printf("health watchdog: current=%q failed gstatic and no candidate reachable; keeping %q", currentTag, currentFailover)
		return
	}

	c.stateMu.Lock()
	stillEligible := c.tunActive && c.prefs.AutoFailover && strings.TrimSpace(c.prefs.SelectedOutbound) == "" && c.ownerInst == inst
	changed := stillEligible && c.failoverOutbound != bestTag
	var lastCfg *pb.GetConfigRes
	if changed {
		c.failoverOutbound = bestTag
		lastCfg = c.lastConfigRes
	}
	c.stateMu.Unlock()

	if !changed {
		return
	}
	log.Printf("health watchdog: failing over %q -> %q (%dms)", currentTag, bestTag, bestMs)
	if lastCfg != nil {
		if err := c.applyConfigRes(lastCfg); err != nil {
			log.Printf("health watchdog: rebuild config after failover failed: %v", err)
		}
	}
}

func probeNodeHTTP204ThroughCore(parent context.Context, inst *core.Instance, nodeTag string, t probeTarget, timeout time.Duration) int64 {
	probeCtx, cancel := context.WithTimeout(parent, timeout)
	defer cancel()
	probeCtx = session.SetForcedOutboundTagToContext(probeCtx, nodeTag)

	start := time.Now()
	conn, err := core.Dial(probeCtx, inst, v2net.TCPDestination(v2net.DomainAddress(t.host), 80))
	if err != nil {
		return -1
	}
	defer func() { _ = conn.Close() }()
	if dl, ok := probeCtx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	} else {
		_ = conn.SetDeadline(time.Now().Add(timeout))
	}

	req := fmt.Sprintf("%s %s HTTP/1.1\r\nHost: %s\r\nUser-Agent: RocketMobile/1.0\r\nConnection: close\r\n\r\n", t.method, t.path, t.host)
	if _, err := io.WriteString(conn, req); err != nil {
		return -1
	}
	line, err := bufio.NewReader(conn).ReadString('\n')
	if err != nil {
		return -1
	}
	parts := strings.SplitN(strings.TrimSpace(line), " ", 3)
	if len(parts) < 2 || !strings.HasPrefix(parts[0], "HTTP/1.") {
		return -1
	}
	if parts[1] != "204" && parts[1] != "200" {
		return -1
	}
	ms := time.Since(start).Milliseconds()
	if ms < 1 {
		ms = 1
	}
	return ms
}

func resolveActiveOutbound(selected string, nodes []OutboundNode) string {
	return resolveEffectiveOutbound(selected, "", nodes)
}

func resolveEffectiveOutbound(selected, failover string, nodes []OutboundNode) string {
	sel := strings.TrimSpace(selected)
	if sel != "" {
		for _, n := range nodes {
			if n.Tag == sel {
				return sel
			}
		}
	}
	fo := strings.TrimSpace(failover)
	if fo != "" {
		for _, n := range nodes {
			if n.Tag == fo {
				return fo
			}
		}
	}
	if len(nodes) > 0 {
		return nodes[0].Tag
	}
	return ""
}

func (c *controller) setWireConnected(ok bool) {
	c.stateMu.Lock()
	c.wireConnected = ok
	c.stateMu.Unlock()
}

func (c *controller) setError(msg string) {
	c.stateMu.Lock()
	c.lastError = msg
	c.stateMu.Unlock()
}

func (c *controller) clearError() {
	c.stateMu.Lock()
	c.lastError = ""
	c.stateMu.Unlock()
}

func (c *controller) isTunActive() bool {
	c.stateMu.RLock()
	defer c.stateMu.RUnlock()
	return c.tunActive
}

func (c *controller) refreshHeapMBCached(now time.Time) int {
	lastNano := c.lastMemReadNano.Load()
	if lastNano == 0 || now.Sub(time.Unix(0, lastNano)) >= memStatsMinInterval {
		var ms goruntime.MemStats
		goruntime.ReadMemStats(&ms)
		mb := int64(ms.HeapAlloc / (1024 * 1024))
		c.cachedHeapMB.Store(mb)
		c.lastMemReadNano.Store(now.UnixNano())
		return int(mb)
	}
	return int(c.cachedHeapMB.Load())
}

func (c *controller) snapshot() statusResponse {
	heapMB := c.refreshHeapMBCached(time.Now())

	c.stateMu.RLock()
	defer c.stateMu.RUnlock()

	outbounds := make([]OutboundNode, len(c.outbounds))
	for i, n := range c.outbounds {
		if lat, ok := c.latencies[n.Tag]; ok {
			n.LatencyMs = lat
		}
		outbounds[i] = n
	}
	mappings := make([]MappingItem, len(c.mappings))
	copy(mappings, c.mappings)

	failover := ""
	if c.prefs.SelectedOutbound == "" {
		failover = c.failoverOutbound
	}
	lanSocksPort := 0
	lanHTTPPort := 0
	if c.prefs.LanShare && c.tunActive {
		lanSocksPort = LanSocksPort
		lanHTTPPort = LanHTTPPort
	}

	return statusResponse{
		Running:          true,
		Mode:             c.conn.EffectiveMode(),
		Addr:             c.conn.ResolvedAddr(),
		HasToken:         c.conn.Token != "",
		RouteMode:        c.prefs.RouteMode,
		SelectedOutbound: c.prefs.SelectedOutbound,
		BlockQuic:        c.prefs.BlockQuic,
		AutoFailover:     c.prefs.AutoFailover,
		LanShare:         c.prefs.LanShare,
		FailoverOutbound: failover,
		LanSocksPort:     lanSocksPort,
		LanHTTPPort:      lanHTTPPort,
		WireConnected:    c.wireConnected,
		TunActive:        c.tunActive,
		ServerCount:      c.serverCount,
		HealthyCount:     c.healthyCount,
		Version:          c.version.Load(),
		ConnectedAtUnix:  c.connectedAtUnix,
		ActiveOutbound:   resolveEffectiveOutbound(c.prefs.SelectedOutbound, failover, c.outbounds),
		UploadBps:        c.uploadBps,
		DownloadBps:      c.downloadBps,
		UploadBytes:      c.uploadBytes,
		DownloadBytes:    c.downloadBytes,
		ActiveConns:      c.activeConns,
		HeapMB:           heapMB,
		Goroutines:       goruntime.NumGoroutine(),
		LastError:        c.lastError,
		DefaultAddr:      c.defaultAddr,
		Outbounds:        outbounds,
		Mappings:         mappings,
	}
}
