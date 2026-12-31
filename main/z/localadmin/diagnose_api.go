package localadmin

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/v2fly/v2ray-core/v5/app/tun/singtun"
	"github.com/v2fly/v2ray-core/v5/main/z/configmerge"
	"github.com/v2fly/v2ray-core/v5/main/z/rocket"
	"github.com/v2fly/v2ray-core/v5/main/z/tunctl"
	"github.com/v2fly/v2ray-core/v5/main/z/wire"
)

func selfExePath() string {
	p, err := os.Executable()
	if err != nil {
		return "?"
	}
	if abs, err := filepath.Abs(p); err == nil {
		return abs
	}
	return p
}

// DiagnoseCheck 单项排查结果。
type DiagnoseCheck struct {
	ID      string   `json:"id"`
	Section string   `json:"section,omitempty"`
	Title   string   `json:"title"`
	OK      bool     `json:"ok"`
	Level   string   `json:"level"` // ok | warn | fail
	Detail  string   `json:"detail"`
	Details []string `json:"details,omitempty"`
	Hint    string   `json:"hint,omitempty"`
	Elapsed string   `json:"elapsed,omitempty"`
}

// DiagnoseReport 一键排查报告。
type DiagnoseReport struct {
	OK      bool            `json:"ok"`
	Summary string          `json:"summary"`
	Verdict string          `json:"verdict,omitempty"` // 根因一句话
	Cause   string          `json:"cause,omitempty"`   // 机器可读原因码
	Fix     string          `json:"fix,omitempty"`     // 建议操作
	Checks  []DiagnoseCheck `json:"checks"`
}

func (h *Handler) PostDiagnose(c *gin.Context) {
	// 网络卡死时系统 DNS 可能无视 cancel；整份报告硬超时，避免排查页一直转圈。
	type result struct{ report DiagnoseReport }
	ch := make(chan result, 1)
	go func() {
		ch <- result{report: h.runDiagnose()}
	}()
	select {
	case r := <-ch:
		c.JSON(http.StatusOK, r.report)
	case <-time.After(18 * time.Second):
		c.JSON(http.StatusOK, DiagnoseReport{
			OK:      false,
			Summary: "排查超时",
			Verdict: "本机 DNS 或出口阻塞，18s 内未完成探测",
			Cause:   "diagnose_timeout",
			Fix:     "先关 TUN 试国内网络，或提权重启 rocket 后重测",
			Checks: []DiagnoseCheck{{
				ID:      "timeout",
				Section: "基础",
				Title:   "排查超时",
				OK:      false,
				Level:   "fail",
				Detail:  "18s 超时，127.0.0.1 DNS 或出口无响应",
				Hint:    "先关闭 TUN 恢复网络后重试",
				Elapsed: "18s",
			}},
		})
	}
}

func (h *Handler) runDiagnose() DiagnoseReport {
	cfg := h.hooks.GetConfig()
	rs := h.hooks.GetRS()
	snap := BuildStatus(rs, cfg, h.store.LoadRuntime())
	if cached, err := h.store.RVStore().LoadConfigCache(); err == nil && cached != nil && cached.Config != nil {
		snap.TunInConfig = rocket.ConfigHasTUN(rs, cached.Config)
	}
	profile, _ := h.store.LoadTunProfile()
	snap.TunLocalUse = profile.Use
	ownerRaw := tunOwnerRawConfig(rs, snap.TunOwnerKey)
	tunIPv4, tunPrefix, tunIfName := effectiveTunAddress(snap, ownerRaw)
	tunOn := snap.TunHijack
	dnsTarget := diagnoseDNSTarget(tunOn)
	localDNS := localCNDNSTarget()

	var (
		osDiag          tunctl.TunDiagSnapshot
		staleCheck      DiagnoseCheck
		directDNSCheck  DiagnoseCheck
		fakeDNSCheck    DiagnoseCheck
		sysDNSCheck     DiagnoseCheck
		tunPTRCheck     DiagnoseCheck
		httpsCNCheck    DiagnoseCheck
		httpsProxyCheck DiagnoseCheck
		foreignCheck    DiagnoseCheck
		wireHostCheck   DiagnoseCheck
		hasWireHost     bool
	)

	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		osDiag = tunctl.CollectTunDiagnostics(tunIPv4, tunPrefix, tunIfName)
	}()
	wg.Add(1)
	go func() {
		defer wg.Done()
		staleCheck = checkStaleDNS(snap)
	}()
	wg.Add(1)
	go func() {
		defer wg.Done()
		directDNSCheck = withCheckTimeout("direct_dns", "国内 DNS", cnDNSHint(snap), 4*time.Second, func() DiagnoseCheck {
			return checkCNDNS(snap)
		})
		directDNSCheck.Section = "DNS"
	}()
	wg.Add(1)
	go func() {
		defer wg.Done()
		fakeDNSCheck = withCheckTimeout("tun_fakedns", "FakeDNS 分流 ("+localDNS+")", "本地 :53 FakeDNS 分流异常", 5*time.Second, func() DiagnoseCheck {
			return checkTunFakeDNS(tunOn, localDNS)
		})
		fakeDNSCheck.Section = "DNS"
		fakeEnabled := len(fakeDNSCheck.Details) > 0 && strings.Contains(fakeDNSCheck.Details[0], "fake=true")
		sysDNSCheck = withCheckTimeout("system_dns_hijack", "系统解析 (OS Resolver)", "系统 DNS 未正确接管到 TUN", 4*time.Second, func() DiagnoseCheck {
			return checkSystemDNSHijack(tunOn, fakeEnabled)
		})
		sysDNSCheck.Section = "DNS"
	}()
	wg.Add(1)
	go func() {
		defer wg.Done()
		tunPTRCheck = withCheckTimeout("tun_ptr", "TUN PTR 反查", "PTR 反查超时会拖慢反向解析", 3*time.Second, func() DiagnoseCheck {
			return checkTunPTR(tunOn, localDNS, tunIPv4)
		})
		tunPTRCheck.Section = "DNS"
	}()

	if tunOn {
		wg.Add(3)
		go func() {
			defer wg.Done()
			httpsCNCheck = withCheckTimeout("https_cn", "国内 HTTPS (www.baidu.com)", cnHTTPSHint(snap), 6*time.Second, func() DiagnoseCheck {
				return checkHTTPSGet("https_cn", "国内 HTTPS (www.baidu.com)",
					"https://www.baidu.com/", "www.baidu.com", dnsTarget, cnHTTPSHint(snap))
			})
			httpsCNCheck.Section = "连通性"
		}()
		go func() {
			defer wg.Done()
			httpsProxyCheck = withCheckTimeout("https_proxy", "外网 HTTPS (www.google.com)", proxyHTTPSHint(snap), 6*time.Second, func() DiagnoseCheck {
				return checkHTTPSGet("https_proxy", "外网 HTTPS (www.google.com)",
					"https://www.google.com/generate_204", "www.google.com", dnsTarget, proxyHTTPSHint(snap))
			})
			httpsProxyCheck.Section = "连通性"
		}()
		go func() {
			defer wg.Done()
			if configmerge.TunRoutesForeignIPToProxy(ownerRaw) {
				foreignCheck = withCheckTimeout("https_foreign_ip", "外网裸 IP TLS (1.1.1.1:443)",
					"代理出站、绑网卡或 geoip:!cn 规则异常",
					5*time.Second, func() DiagnoseCheck { return checkForeignIPProxy(snap) })
			} else {
				foreignCheck = DiagnoseCheck{
					ID:     "foreign_ip_policy",
					Title:  "外网裸 IP 策略 (Mode A)",
					OK:     true,
					Level:  "ok",
					Detail: "Mode A 黑名单模式（无 geoip:!cn 规则），未入榜裸 IP 走直连，跳过代理探测",
				}
			}
			foreignCheck.Section = "连通性"
		}()
	} else {
		wg.Add(2)
		go func() {
			defer wg.Done()
			httpsCNCheck = withCheckTimeout("https_cn", "国内 HTTPS (www.baidu.com:443)", cnHTTPSHint(snap), 5*time.Second, func() DiagnoseCheck {
				return checkTCP("https_cn", "国内 HTTPS (www.baidu.com:443)", "www.baidu.com:443", dnsTarget, cnHTTPSHint(snap))
			})
			httpsCNCheck.Section = "连通性"
		}()
		go func() {
			defer wg.Done()
			httpsProxyCheck = withCheckTimeout("https_proxy", "外网 HTTPS (www.google.com:443)", proxyHTTPSHint(snap), 5*time.Second, func() DiagnoseCheck {
				return checkTCP("https_proxy", "外网 HTTPS (www.google.com:443)", "www.google.com:443", dnsTarget, proxyHTTPSHint(snap))
			})
			httpsProxyCheck.Section = "连通性"
		}()
	}

	if snap.Mode != "local" {
		if addr := strings.TrimSpace(snap.Addr); addr != "" {
			host := wire.HostFromURL(addr)
			if host != "" {
				port := wire.PortFromURL(addr)
				if port == "" {
					port = "443"
				}
				hasWireHost = true
				wg.Add(1)
				go func() {
					defer wg.Done()
					if snap.WireConnected {
						wireHostCheck = DiagnoseCheck{
							ID:     "wire_host",
							Title:  "控制面 " + host + ":" + port,
							OK:     true,
							Level:  "ok",
							Detail: "Wire 已连接",
						}
					} else {
						wireHostCheck = withCheckTimeout("wire_host", "控制面 "+host+":"+port,
							"控制面不通，检查本机网络或服务端防火墙", 5*time.Second, func() DiagnoseCheck {
								return checkTCP("wire_host", "控制面 "+host+":"+port, net.JoinHostPort(host, port), dnsTarget,
									"控制面不通，检查本机网络或服务端防火墙")
							})
					}
					wireHostCheck.Section = "连通性"
				}()
			}
		}
	}

	wg.Wait()

	checks := make([]DiagnoseCheck, 0, 22)
	checks = append(checks,
		DiagnoseCheck{
			ID:      "build",
			Section: "基础",
			Title:   "客户端版本",
			OK:      true,
			Level:   "ok",
			Detail:  ClientBuild + " · " + selfExePath(),
		},
		h.checkRuntimeSnapshot(snap),
		checkElevated(),
	)
	if osDiag.ProcessPriority != "" {
		checks = append(checks, checkProcessPriority(osDiag))
	}
	checks = append(checks,
		checkWire(snap),
		checkInstances(snap),
	)
	checks = append(checks,
		checkTun(snap),
		checkTunConfigAndRules(snap, profile, ownerRaw),
		checkTunDataplane(snap),
		h.checkBindInterface(snap),
	)
	checks = append(checks,
		checkTunOSInterfaces(snap, osDiag, tunIPv4, tunPrefix),
		checkTunOSRoutes(snap, osDiag),
		checkSystemProxyConflict(osDiag),
	)
	checks = append(checks,
		staleCheck,
		checkPort53Owner(snap, osDiag),
		checkOSDNSTakeover(snap, osDiag),
		directDNSCheck,
		fakeDNSCheck,
		sysDNSCheck,
		tunPTRCheck,
	)
	checks = append(checks, httpsCNCheck, httpsProxyCheck)
	if tunOn {
		checks = append(checks, foreignCheck)
	}
	if hasWireHost {
		checks = append(checks, wireHostCheck)
	}
	checks = append(checks, checkOutboundsAndFaults(snap))

	for i := range checks {
		if checks[i].ID == "https_proxy" && !checks[i].OK && !tunOn {
			checks[i].Level = "warn"
			checks[i].Hint = "TUN 未开，外网直连失败正常"
		}
		if checks[i].Level == "ok" {
			checks[i].Hint = ""
		}
	}

	fail, warn := 0, 0
	byID := make(map[string]DiagnoseCheck, len(checks))
	for _, ch := range checks {
		byID[ch.ID] = ch
		switch ch.Level {
		case "fail":
			fail++
		case "warn":
			warn++
		}
	}
	verdict, cause, fix := synthesizeVerdict(tunOn, byID)
	summary := fmt.Sprintf("共 %d 项：通过 %d，警告 %d，失败 %d", len(checks), len(checks)-fail-warn, warn, fail)
	if verdict != "" {
		summary = summary + "｜根因：" + verdict
	}
	return DiagnoseReport{
		OK:      fail == 0,
		Summary: summary,
		Verdict: verdict,
		Cause:   cause,
		Fix:     fix,
		Checks:  checks,
	}
}

func checkElevated() DiagnoseCheck {
	start := time.Now()
	if runtime.GOOS != "windows" {
		return DiagnoseCheck{
			ID:      "elevated",
			Section: "基础",
			Title:   "管理员权限",
			OK:      true,
			Level:   "ok",
			Detail:  "非 Windows 跳过",
			Elapsed: time.Since(start).Round(time.Millisecond).String(),
		}
	}
	ok := tunctl.IsElevated()
	ch := DiagnoseCheck{
		ID:      "elevated",
		Section: "基础",
		Title:   "管理员权限",
		OK:      ok,
		Elapsed: time.Since(start).Round(time.Millisecond).String(),
	}
	if ok {
		ch.Level = "ok"
		ch.Detail = "已提权"
	} else {
		ch.Level = "fail"
		ch.Detail = "未提权"
		ch.Hint = "在状态页开启提权自启并提权重启"
	}
	return ch
}

func checkWire(snap StatusSnapshot) DiagnoseCheck {
	start := time.Now()
	ch := DiagnoseCheck{ID: "wire", Section: "基础", Title: "控制面连接", Elapsed: time.Since(start).Round(time.Millisecond).String()}
	if snap.Mode == "local" {
		ch.OK = true
		ch.Level = "ok"
		ch.Detail = "本地模式"
		return ch
	}
	if !snap.AgentReady {
		ch.OK = false
		ch.Level = "warn"
		ch.Detail = "Agent 未就绪"
		ch.Hint = "在运行配置填写地址与 token"
		return ch
	}
	if snap.WireConnected {
		ch.OK = true
		ch.Level = "ok"
		ch.Detail = "已连接"
		if snap.Addr != "" {
			ch.Detail += " " + snap.Addr
		}
		return ch
	}
	ch.OK = false
	ch.Level = "fail"
	ch.Detail = "未连接"
	if snap.LastError != "" {
		ch.Detail += "：" + snap.LastError
	}
	ch.Hint = "点「立即重连」，或检查网络与 token"
	return ch
}

func checkInstances(snap StatusSnapshot) DiagnoseCheck {
	ch := DiagnoseCheck{
		ID:      "instances",
		Section: "基础",
		Title:   "v2ray 实例",
		Detail:  fmt.Sprintf("健康 %d / 总数 %d", snap.HealthyCount, snap.ServerCount),
	}
	if snap.ServerCount == 0 {
		ch.OK = false
		ch.Level = "fail"
		ch.Hint = "未加载到配置，检查状态页错误信息"
		return ch
	}
	if snap.HealthyCount == 0 {
		ch.OK = false
		ch.Level = "fail"
		ch.Hint = "全部实例未运行，检查端口占用或配置错误"
		return ch
	}
	if snap.HealthyCount < snap.ServerCount {
		ch.OK = true
		ch.Level = "warn"
		ch.Hint = "部分实例启动失败，查看状态页错误"
		return ch
	}
	ch.OK = true
	ch.Level = "ok"
	return ch
}

func checkTun(snap StatusSnapshot) DiagnoseCheck {
	ch := DiagnoseCheck{ID: "tun", Section: "TUN", Title: "TUN 状态"}
	if !snap.TunLocalUse {
		ch.OK = true
		ch.Level = "ok"
		ch.Detail = "未启用"
		return ch
	}
	if snap.TunActive && snap.TunEnabled {
		if snap.TunHijack {
			ch.OK = true
			ch.Level = "ok"
			ch.Detail = "运行中"
			if snap.TunIfName != "" {
				ch.Detail += "（" + snap.TunIfName + "）"
			}
			return ch
		}
		ch.OK = true
		ch.Level = "warn"
		ch.Detail = "网卡已起，路由已暂停"
		if zh := tunctl.HijackPausedZH(snap.TunHijackPaused); zh != "" {
			ch.Detail += "：" + zh
		}
		return ch
	}
	ch.OK = false
	ch.Level = "fail"
	if snap.TunDegraded != "" {
		ch.Detail = snap.TunDegraded
	} else {
		ch.Detail = "已启用但未生效"
	}
	ch.Hint = "检查权限、端口占用或虚拟网卡残留，尝试重开 TUN"
	if runtime.GOOS == "darwin" {
		ch.Hint = "检查 root 提权状态与 utun 残留后重开 TUN"
	}
	return ch
}

func (h *Handler) checkBindInterface(snap StatusSnapshot) DiagnoseCheck {
	start := time.Now()
	ch := DiagnoseCheck{ID: "bind_iface", Section: "TUN", Title: "出站绑网卡", Elapsed: time.Since(start).Round(time.Millisecond).String()}
	profile, _ := h.store.LoadTunProfile()
	candidates := tunctl.ListBindInterfaceCandidates()
	effective := snap.TunBindIface
	if effective == "" {
		effective = tunctl.CurrentBindInterface()
	}
	if effective == "" {
		effective = strings.TrimSpace(profile.BindInterface)
	}
	ch.Elapsed = time.Since(start).Round(time.Millisecond).String()
	ch.Detail = fmt.Sprintf("当前=%q 候选=%v", effective, candidates)
	if len(candidates) == 0 {
		ch.OK = false
		ch.Level = "fail"
		ch.Hint = "未检测到可用物理网卡"
		return ch
	}
	if effective == "" {
		ch.OK = true
		ch.Level = "ok"
		ch.Detail = "自动（候选 " + strings.Join(candidates, ", ") + "）"
		return ch
	}
	if tunctl.BindInterfaceKnown(effective) {
		ch.OK = true
		ch.Level = "ok"
		return ch
	}
	ch.OK = false
	ch.Level = "fail"
	ch.Detail = fmt.Sprintf("绑网卡 %q 不在本机候选中：%v", effective, candidates)
	ch.Hint = "在 TUN 页清空绑网卡或改选本机网卡"
	return ch
}

func checkStaleDNS(snap StatusSnapshot) DiagnoseCheck {
	start := time.Now()
	stale := tunctl.StaleLoopbackDNSInterfaces()
	ch := DiagnoseCheck{
		ID:      "stale_dns",
		Section: "DNS",
		Title:   "系统 DNS 残留",
		Elapsed: time.Since(start).Round(time.Millisecond).String(),
	}
	if snap.TunHijack {
		if runtime.GOOS == "darwin" {
			ch.OK = true
			ch.Level = "ok"
			ch.Detail = "本地 DNS 转发接管中"
			return ch
		}
		if len(stale) == 0 {
			ch.OK = true
			ch.Level = "ok"
			ch.Detail = "物理网卡无 127.0.0.1 残留"
			return ch
		}
		ch.OK = false
		ch.Level = "warn"
		ch.Detail = "物理网卡仍固定 127.0.0.1：" + strings.Join(stale, ", ")
		ch.Hint = "关闭 TUN 后重启，或将物理网卡 DNS 改回自动"
		return ch
	}
	if len(stale) == 0 {
		ch.OK = true
		ch.Level = "ok"
		ch.Detail = "无残留"
		return ch
	}
	ch.OK = false
	ch.Level = "fail"
	ch.Detail = "DNS 残留 127.0.0.1：" + strings.Join(stale, ", ")
	ch.Hint = "提权重启，或将网卡 DNS 改回自动"
	return ch
}

func checkTCP(id, title, address, dnsTarget, hint string) DiagnoseCheck {
	start := time.Now()
	ch := DiagnoseCheck{ID: id, Title: title, Hint: hint}
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		ch.OK = false
		ch.Level = "fail"
		ch.Detail = err.Error()
		ch.Elapsed = time.Since(start).Round(time.Millisecond).String()
		return ch
	}
	dialAddr := address
	if ip := net.ParseIP(host); ip == nil {
		ips, _, resErr := resolveHostIPsPrefer(host, dnsTarget, 2*time.Second)
		if resErr != nil || len(ips) == 0 {
			ch.OK = false
			ch.Level = "fail"
			if resErr != nil {
				ch.Detail = "DNS：" + resErr.Error()
			} else {
				ch.Detail = "DNS：无记录"
			}
			ch.Elapsed = time.Since(start).Round(time.Millisecond).String()
			return ch
		}
		dialAddr = net.JoinHostPort(ips[0], port)
	}
	d := net.Dialer{Timeout: 3 * time.Second}
	conn, err := d.DialContext(context.Background(), "tcp", dialAddr)
	ch.Elapsed = time.Since(start).Round(time.Millisecond).String()
	if err != nil {
		ch.OK = false
		ch.Level = "fail"
		ch.Detail = err.Error()
		return ch
	}
	_ = conn.Close()
	ch.OK = true
	ch.Level = "ok"
	ch.Detail = "TCP 连通"
	if dialAddr != address {
		ch.Detail = "经 " + dialAddr + " TCP 连通"
	}
	return ch
}

func diagnoseDNSTarget(tunOn bool) string {
	if tunOn {
		return localCNDNSTarget()
	}
	return tunctl.PrimaryPhysicalDNS()
}

func withCheckTimeout(id, title, hint string, d time.Duration, fn func() DiagnoseCheck) DiagnoseCheck {
	done := make(chan DiagnoseCheck, 1)
	go func() {
		done <- fn()
	}()
	select {
	case r := <-done:
		if r.ID == "" {
			r.ID = id
		}
		if r.Title == "" {
			r.Title = title
		}
		return r
	case <-time.After(d):
		return DiagnoseCheck{
			ID:      id,
			Title:   title,
			OK:      false,
			Level:   "fail",
			Detail:  fmt.Sprintf("探测超时 %s", d.Round(time.Millisecond)),
			Hint:    hint,
			Elapsed: d.Round(time.Millisecond).String(),
		}
	}
}

func resolveHostIPsPrefer(host, dnsAddr string, timeout time.Duration) (ips []string, fake bool, err error) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	r := &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			d := net.Dialer{Timeout: timeout}
			// 强制走指定 DNS，避开 Windows 系统解析（卡死时常无视 ctx）。
			return d.DialContext(ctx, "udp", dnsAddr)
		},
	}
	addrs, err := r.LookupHost(ctx, host)
	if err != nil {
		return nil, false, err
	}
	for _, a := range addrs {
		ips = append(ips, a)
		if addr, perr := netip.ParseAddr(a); perr == nil && singtun.IsFakeDNSAddr(addr) {
			fake = true
		}
	}
	return ips, fake, nil
}

func diagnoseHTTPClientToIP(ip, serverName string) *http.Client {
	return &http.Client{
		Timeout: 5 * time.Second,
		Transport: &http.Transport{
			Proxy: nil,
			DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
				_, port, err := net.SplitHostPort(addr)
				if err != nil {
					port = "443"
				}
				d := net.Dialer{Timeout: 3 * time.Second}
				return d.DialContext(ctx, network, net.JoinHostPort(ip, port))
			},
			TLSClientConfig: &tls.Config{
				ServerName: serverName,
				MinVersion: tls.VersionTLS12,
			},
			TLSHandshakeTimeout:   3 * time.Second,
			ResponseHeaderTimeout: 3 * time.Second,
			ForceAttemptHTTP2:     false,
		},
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

// checkHTTPSGet 先 PreferGo 解析，再按 IP 拨号（带 SNI），避免系统 DNS 挂死拖垮排查。
func checkHTTPSGet(id, title, rawURL, host, dnsTarget, hint string) DiagnoseCheck {
	start := time.Now()
	ch := DiagnoseCheck{ID: id, Title: title, Hint: hint}
	ips, fake, err := resolveHostIPsPrefer(host, dnsTarget, 2*time.Second)
	if err != nil || len(ips) == 0 {
		ch.OK = false
		ch.Level = "fail"
		ch.Elapsed = time.Since(start).Round(time.Millisecond).String()
		if err != nil {
			ch.Detail = "DNS：" + err.Error()
		} else {
			ch.Detail = "DNS：无记录"
		}
		return ch
	}
	resolveNote := fmt.Sprintf("解析 %v", ips)
	if fake {
		resolveNote += "（含 FakeDNS）"
	}
	req, err := http.NewRequest(http.MethodGet, rawURL, nil)
	if err != nil {
		ch.OK = false
		ch.Level = "fail"
		ch.Detail = resolveNote + "；" + err.Error()
		ch.Elapsed = time.Since(start).Round(time.Millisecond).String()
		return ch
	}
	resp, err := diagnoseHTTPClientToIP(ips[0], host).Do(req)
	ch.Elapsed = time.Since(start).Round(time.Millisecond).String()
	if err != nil {
		ch.OK = false
		ch.Level = "fail"
		ch.Detail = resolveNote + "；" + err.Error()
		return ch
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	_ = resp.Body.Close()
	ch.OK = true
	ch.Level = "ok"
	ch.Detail = fmt.Sprintf("%s；HTTP %d", resolveNote, resp.StatusCode)
	return ch
}

func tunOwnerRawConfig(rs *rocket.RS, ownerKey string) string {
	if rs == nil {
		return ""
	}
	servers := rs.ServerSnapshot()
	if ownerKey != "" {
		if srv := servers[ownerKey]; srv != nil && srv.RawJSON != "" {
			return srv.RawJSON
		}
	}
	for _, srv := range servers {
		if srv != nil && srv.IsTunOwner && srv.RawJSON != "" {
			return srv.RawJSON
		}
	}
	return ""
}

// checkForeignIPProxy 不经域名/FakeDNS，直连海外 IP:443 做 TLS，专测 geoip:!cn→代理出站。
func checkForeignIPProxy(snap StatusSnapshot) DiagnoseCheck {
	_ = snap
	start := time.Now()
	ch := DiagnoseCheck{
		ID:    "https_foreign_ip",
		Title: "外网代理路径 (1.1.1.1:443 TLS)",
		Hint:  "此项失败而 Google FakeDNS 仍过：代理出站/绑网卡有问题，或浏览器 DoH 拿到真 IP 后走不通",
	}
	d := net.Dialer{Timeout: 3 * time.Second}
	raw, err := d.DialContext(context.Background(), "tcp", "1.1.1.1:443")
	if err != nil {
		ch.OK = false
		ch.Level = "fail"
		ch.Detail = err.Error()
		ch.Elapsed = time.Since(start).Round(time.Millisecond).String()
		return ch
	}
	tlsConn := tls.Client(raw, &tls.Config{
		ServerName:         "cloudflare-dns.com",
		InsecureSkipVerify: false,
		MinVersion:         tls.VersionTLS12,
	})
	_ = tlsConn.SetDeadline(time.Now().Add(3 * time.Second))
	err = tlsConn.Handshake()
	_ = tlsConn.Close()
	ch.Elapsed = time.Since(start).Round(time.Millisecond).String()
	if err != nil {
		ch.OK = false
		ch.Level = "fail"
		ch.Detail = "TCP 通但 TLS 失败：" + err.Error()
		return ch
	}
	ch.OK = true
	ch.Level = "ok"
	ch.Detail = "TLS 握手成功（非 FakeDNS，真代理路径）"
	return ch
}

// localCNDNSTarget TUN 开启时本机 DNS 探测地址（按平台实际劫持目标）。
func localCNDNSTarget() string {
	switch runtime.GOOS {
	case "linux", "windows":
		return "127.0.0.1:53"
	default:
		// Darwin：进程内本地 DNS 转发监听 :53，转发到 53535 dokodemo。
		return "127.0.0.1:53"
	}
}

// checkCNDNS TUN 开启时测本机 DNS（平台 DNS 劫持→国内解析）；关闭时测配置的物理直连 DNS。
func checkCNDNS(snap StatusSnapshot) DiagnoseCheck {
	start := time.Now()
	tunOn := snap.TunHijack
	if tunOn {
		target := localCNDNSTarget()
		ch := DiagnoseCheck{
			ID:      "direct_dns",
			Section: "DNS",
			Title:   "国内 DNS (" + target + ")",
			Hint:    cnDNSHint(snap),
		}
		ips, _, err := resolveHostIPsPrefer("www.baidu.com", target, 2*time.Second)
		ch.Elapsed = time.Since(start).Round(time.Millisecond).String()
		if err != nil {
			ch.OK = false
			ch.Level = "fail"
			ch.Detail = err.Error()
			return ch
		}
		ch.OK = true
		ch.Level = "ok"
		ch.Detail = fmt.Sprintf("解析 www.baidu.com → %v", ips)
		return ch
	}
	physDNS := tunctl.PrimaryPhysicalDNS()
	return checkTCP("direct_dns", "直连 DNS ("+physDNS+")", physDNS, physDNS, cnDNSHint(snap))
}

func cnDNSHint(snap StatusSnapshot) string {
	if snap.TunHijack {
		return "本机 :53 或国内 DNS 上游未通，尝试重开 TUN 或重启"
	}
	return "无法连接物理 DNS " + tunctl.PrimaryPhysicalDNS()
}

func cnHTTPSHint(snap StatusSnapshot) string {
	if snap.TunHijack {
		return "检查 geosite:cn 规则与国内 DNS 解析"
	}
	return "检查本机网络与 DNS"
}

func proxyHTTPSHint(snap StatusSnapshot) string {
	if snap.TunHijack {
		return "检查代理节点、出站绑网卡与 FakeDNS"
	}
	return "TUN 未开"
}

func (h *Handler) checkRuntimeSnapshot(snap StatusSnapshot) DiagnoseCheck {
	parts := []string{
		fmt.Sprintf("os=%s elevated=%v", snap.OS, snap.Elevated),
		fmt.Sprintf("tun_use=%v active=%v hijack=%v paused=%q if=%q owner=%q", snap.TunLocalUse, snap.TunActive, snap.TunHijack, snap.TunHijackPaused, snap.TunIfName, snap.TunOwnerKey),
		fmt.Sprintf("bind=%q auto=%v", snap.TunBindIface, snap.TunBindAuto),
		fmt.Sprintf("wire=%v servers=%d/%d", snap.WireConnected, snap.HealthyCount, snap.ServerCount),
	}
	if snap.TunDegraded != "" {
		parts = append(parts, "degraded="+snap.TunDegraded)
	}
	for _, srv := range snap.Servers {
		if srv.LastError == "" {
			continue
		}
		parts = append(parts, fmt.Sprintf("err[%s]=%s", srv.Key, truncateDiag(srv.LastError, 120)))
	}
	return DiagnoseCheck{
		ID:      "snapshot",
		Section: "基础",
		Title:   "运行快照",
		OK:      true,
		Level:   "ok",
		Detail:  strings.Join(parts, " · "),
	}
}

func truncateDiag(s string, n int) string {
	s = strings.TrimSpace(s)
	if n <= 0 || len(s) <= n {
		return s
	}
	return s[:n] + "…"
}

func checkOK(byID map[string]DiagnoseCheck, id string) bool {
	ch, ok := byID[id]
	return ok && ch.OK
}

func checkLevel(byID map[string]DiagnoseCheck, id string) string {
	if ch, ok := byID[id]; ok {
		return ch.Level
	}
	return ""
}

func synthesizeVerdict(tunOn bool, byID map[string]DiagnoseCheck) (verdict, cause, fix string) {
	if !tunOn {
		return "TUN 未开启，当前仅测试直连",
			"tun_off",
			"开启 TUN 后重新排查"
	}
	if checkLevel(byID, "elevated") == "fail" {
		return "未以管理员运行，无法修改路由与 DNS",
			"not_elevated",
			"在状态页开启提权自启并提权重启"
	}
	if checkLevel(byID, "bind_iface") == "fail" {
		return "配置的绑网卡在本机不存在",
			"bad_bind",
			"在 TUN 页清空绑网卡或选择本机网卡后重开 TUN"
	}
	if checkLevel(byID, "tun") == "fail" {
		return "TUN 未正常启动",
			"tun_inactive",
			"查看「TUN 状态」明细，确认已提权后重开 TUN"
	}
	if checkLevel(byID, "tun_config_rules") == "fail" {
		return "TUN 代理规则为空",
			"tun_proxy_rules_empty",
			"检查 routing.rules 是否配置了指向代理出站的规则"
	}
	if checkLevel(byID, "tun_os_ifaces") == "fail" {
		ch := byID["tun_os_ifaces"]
		if strings.Contains(ch.Detail, "网段冲突") {
			return "本机网段与 TUN 地址重叠",
				"tun_subnet_conflict",
				"在 TUN 页将本机 TUN IPv4 改为不冲突的 CGNAT 地址段"
		}
		return "系统未找到活跃 TUN 网卡",
			"tun_inactive",
			"检查「网卡与网段冲突」明细，重开 TUN 或提权重启"
	}
	if checkLevel(byID, "os_routes") == "fail" {
		return "缺少 198.18.0.0/15 FakeDNS 路由",
			"tun_fakedns_route_missing",
			"重开 TUN 或提权重启"
	}
	if checkLevel(byID, "os_dns_takeover") == "fail" {
		return "系统 DNS 未接管",
			"os_dns_not_taken_over",
			"提权重启或重开 TUN，检查 NRPT/系统 DNS 权限"
	}
	if checkLevel(byID, "dns_port53") == "fail" {
		ch := byID["dns_port53"]
		return "本机 53 端口被其它进程占用：" + ch.Detail,
			"dns_port53_occupied",
			"关闭占用 53 端口的程序（如 Clash/AdGuard/ICS/Docker）后重开 TUN"
	}
	if checkLevel(byID, "instances") == "fail" {
		return "v2ray 实例未启动",
			"instance_down",
			"查看状态页实例错误并修正配置或端口冲突"
	}

	cnDNS := checkOK(byID, "direct_dns")
	cnHTTP := checkOK(byID, "https_cn")
	proxyHTTP := checkOK(byID, "https_proxy")
	foreignIP := checkOK(byID, "https_foreign_ip")
	_, hasForeign := byID["https_foreign_ip"]
	sysDNSHijackFail := checkLevel(byID, "system_dns_hijack") == "fail"

	switch {
	case !cnDNS && proxyHTTP:
		return "国内 DNS 解析失败，外网靠 FakeDNS 连通",
			"cn_dns_upstream",
			"检查国内 DNS 上游配置并重开 TUN"
	case !cnHTTP && !proxyHTTP:
		return "国内外 HTTPS 均失败",
			"tun_total",
			"检查实例状态与物理网络，重开 TUN 或重启"
	case !cnHTTP && proxyHTTP && (!hasForeign || foreignIP):
		return "国内 HTTPS 失败、外网正常",
			"cn_https_path",
			"检查 geosite:cn 规则与国内 DNS"
	case !proxyHTTP && hasForeign && foreignIP:
		return "海外裸 IP 代理正常，域名 HTTPS 失败",
			"fakedns_or_domain",
			"检查 FakeDNS、sniffing 与域名路由规则"
	case proxyHTTP && hasForeign && !foreignIP:
		return "FakeDNS 域名正常，海外裸 IP TLS 失败",
			"proxy_ip_path",
			"检查代理出站、geoip:!cn 规则与绑网卡"
	case !proxyHTTP:
		return "外网代理链路不通",
			"proxy_dead",
			"检查代理节点连通性、出站配置与默认路由"
	case sysDNSHijackFail:
		return "本地 :53 FakeDNS 正常，但系统解析未命中",
			"system_dns_not_hijacked",
			"检查 NRPT 规则、物理网卡 IPv6 DNS 并清理 DNS 缓存"
	case cnHTTP && proxyHTTP && (!hasForeign || foreignIP):
		if checkLevel(byID, "sys_proxy") == "warn" {
			return "TUN 链路正常，但存在活动系统代理或环境变量代理",
				"system_proxy_conflict",
				"关闭系统代理或清除 HTTP_PROXY 等环境变量"
		}
		return "本机 TUN 链路自检通过",
			"browser_side",
			"如浏览器仍不通，检查浏览器 DoH、扩展或安全软件"
	default:
		return "存在异常检查项，请查看上方 FAIL/WARN 明细",
			"mixed",
			"对照 FAIL/WARN 条目处理"
	}
}
