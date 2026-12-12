package mitmctl

import (
	"context"
	"encoding/base64"
	"fmt"
	"html"
	"net"
	"net/http"
	"sort"
	"sync"
	"time"

	qrcode "github.com/skip2/go-qrcode"
)

const defaultCAPortalTTL = 10 * time.Minute

// CAPortalURL 单个局域网接口上的扫码证书安装入口。
type CAPortalURL struct {
	Interface string `json:"interface"`
	IP        string `json:"ip"`
	URL       string `json:"url"`
	QRDataURL string `json:"qr_data_url"`
}

// CAPortalStatus 临时局域网证书安装门户的运行状态。
type CAPortalStatus struct {
	Running   bool          `json:"running"`
	Port      int           `json:"port,omitempty"`
	ExpiresAt string        `json:"expires_at,omitempty"`
	URLs      []CAPortalURL `json:"urls,omitempty"`
}

// CAPortal 仅提供公钥证书下载的临时局域网 HTTP 门户（绝不暴露私钥、抓包流与管理接口）。
type CAPortal struct {
	mu        sync.Mutex
	mgr       *Manager
	ln        net.Listener
	srv       *http.Server
	port      int
	expiresAt time.Time
	timer     *time.Timer
}

func (m *Manager) portalInstance() *CAPortal {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.portal == nil {
		m.portal = &CAPortal{mgr: m}
	}
	return m.portal
}

// StartCAPortal 开启或续期临时局域网证书安装门户（默认 10 分钟后自动关闭）。
func (m *Manager) StartCAPortal(ttl time.Duration) (*CAPortalStatus, error) {
	return m.portalInstance().Start(ttl)
}

// StopCAPortal 立即关闭临时局域网证书安装门户。
func (m *Manager) StopCAPortal() CAPortalStatus {
	return m.portalInstance().Stop()
}

// CAPortalStatus 返回当前门户状态。
func (m *Manager) CAPortalStatus() CAPortalStatus {
	return m.portalInstance().Status()
}

func (p *CAPortal) Start(ttl time.Duration) (*CAPortalStatus, error) {
	if ttl <= 0 {
		ttl = defaultCAPortalTTL
	}
	// 先确保 CA 存在
	if _, err := p.mgr.loadCACertificate(); err != nil {
		return nil, err
	}

	p.mu.Lock()
	if p.srv != nil && p.ln != nil {
		p.resetTimerLocked(ttl)
		st := p.buildStatusLocked()
		p.mu.Unlock()
		return &st, nil
	}

	ln, err := net.Listen("tcp", "0.0.0.0:0")
	if err != nil {
		p.mu.Unlock()
		return nil, fmt.Errorf("开启证书扫码门户监听失败: %w", err)
	}
	tcpAddr, _ := ln.Addr().(*net.TCPAddr)
	port := 0
	if tcpAddr != nil {
		port = tcpAddr.Port
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/", p.handleIndex)
	mux.HandleFunc("/ca.mobileconfig", p.handleMobileConfig)
	mux.HandleFunc("/ca.cer", p.handleCER)
	mux.HandleFunc("/ca.pem", p.handlePEM)
	mux.HandleFunc("/ca.android", p.handleAndroid)

	srv := &http.Server{
		Handler:           mux,
		ReadHeaderTimeout: 5 * time.Second,
	}
	p.ln = ln
	p.srv = srv
	p.port = port
	p.resetTimerLocked(ttl)
	st := p.buildStatusLocked()
	p.mu.Unlock()

	go func() {
		_ = srv.Serve(ln)
	}()
	return &st, nil
}

func (p *CAPortal) resetTimerLocked(ttl time.Duration) {
	p.expiresAt = time.Now().Add(ttl)
	if p.timer != nil {
		p.timer.Stop()
	}
	p.timer = time.AfterFunc(ttl, func() {
		p.Stop()
	})
}

func (p *CAPortal) Stop() CAPortalStatus {
	p.mu.Lock()
	srv := p.srv
	ln := p.ln
	if p.timer != nil {
		p.timer.Stop()
		p.timer = nil
	}
	p.srv = nil
	p.ln = nil
	p.port = 0
	p.expiresAt = time.Time{}
	p.mu.Unlock()

	if srv != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		_ = srv.Shutdown(ctx)
		cancel()
	} else if ln != nil {
		_ = ln.Close()
	}
	return CAPortalStatus{Running: false}
}

func (p *CAPortal) Status() CAPortalStatus {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.buildStatusLocked()
}

func (p *CAPortal) buildStatusLocked() CAPortalStatus {
	if p.srv == nil || p.port <= 0 {
		return CAPortalStatus{Running: false}
	}
	ips := listPortalIPs()
	urls := make([]CAPortalURL, 0, len(ips))
	for _, item := range ips {
		rawURL := fmt.Sprintf("http://%s:%d/", item.ip, p.port)
		qrData := ""
		if png, err := qrcode.Encode(rawURL, qrcode.Medium, 200); err == nil {
			qrData = "data:image/png;base64," + base64.StdEncoding.EncodeToString(png)
		}
		urls = append(urls, CAPortalURL{
			Interface: item.iface,
			IP:        item.ip,
			URL:       rawURL,
			QRDataURL: qrData,
		})
	}
	return CAPortalStatus{
		Running:   true,
		Port:      p.port,
		ExpiresAt: p.expiresAt.UTC().Format(time.RFC3339),
		URLs:      urls,
	}
}

func (p *CAPortal) handleIndex(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" {
		http.NotFound(w, r)
		return
	}
	info, err := p.mgr.CAInfo()
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	_, _ = fmt.Fprintf(w, `<!doctype html>
<html lang="zh-CN">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width,initial-scale=1,maximum-scale=1" />
<title>Rocket MITM CA 安装</title>
<style>
  body { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; margin: 0; padding: 20px; background: #0f172a; color: #f8fafc; line-height: 1.5; }
  .wrap { max-width: 460px; margin: 0 auto; }
  .card { background: #1e293b; border: 1px solid #334155; border-radius: 14px; padding: 18px; margin-bottom: 14px; }
  h1 { font-size: 20px; margin: 0 0 6px; }
  h2 { font-size: 15px; margin: 0 0 8px; color: #93c5fd; }
  p { margin: 6px 0; font-size: 13px; color: #cbd5e1; }
  .meta { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 11px; color: #94a3b8; word-break: break-all; }
  .btn { display: block; text-align: center; background: #2563eb; color: #fff; text-decoration: none; font-weight: 600; padding: 12px 14px; border-radius: 10px; margin-top: 10px; font-size: 14px; }
  .btn.sec { background: #334155; }
  ol { margin: 8px 0 0 18px; padding: 0; font-size: 13px; color: #cbd5e1; }
  li { margin: 4px 0; }
</style>
</head>
<body>
<div class="wrap">
  <div class="card">
    <h1>Rocket 抓包根证书安装</h1>
    <p>此页面仅提供公钥证书下载，不暴露私钥与抓包数据。</p>
    <p class="meta">Subject: %s<br/>SHA-1: %s<br/>Android Hash: %s.0</p>
  </div>
  <div class="card">
    <h2>iPhone / iPad（Safari 打开最佳）</h2>
    <a class="btn" href="/ca.mobileconfig">下载 iOS 描述文件 (.mobileconfig)</a>
    <ol>
      <li>点「允许」下载描述文件，然后进入「设置 → 已下载描述文件」完成安装。</li>
      <li><b>关键一步</b>：打开「设置 → 通用 → 关于本机 → 证书信任设置」，开启此证书的完全信任。</li>
    </ol>
  </div>
  <div class="card">
    <h2>Android / 其他设备</h2>
    <a class="btn" href="/ca.cer">下载 CA.cer（用户证书）</a>
    <a class="btn sec" href="/ca.android">下载 %s.0（Root 系统证书）</a>
    <a class="btn sec" href="/ca.pem">下载 CA.pem</a>
    <ol>
      <li>系统「设置 → 安全 / 密码与安全 → 安装证书 → CA 证书」，选择刚下载的 <code>ca.cer</code>。</li>
    </ol>
  </div>
</div>
</body>
</html>`,
		html.EscapeString(info.Subject),
		html.EscapeString(info.SHA1),
		html.EscapeString(info.AndroidHash),
		html.EscapeString(info.AndroidHash),
	)
}

func (p *CAPortal) handleMobileConfig(w http.ResponseWriter, _ *http.Request) {
	data, err := p.mgr.MobileConfig()
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/x-apple-aspen-config")
	w.Header().Set("Content-Disposition", `attachment; filename="rocket-mitm-ca.mobileconfig"`)
	_, _ = w.Write(data)
}

func (p *CAPortal) handleCER(w http.ResponseWriter, _ *http.Request) {
	der, err := p.mgr.CACertDER()
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/x-x509-ca-cert")
	w.Header().Set("Content-Disposition", `attachment; filename="rocket-mitm-ca.cer"`)
	_, _ = w.Write(der)
}

func (p *CAPortal) handlePEM(w http.ResponseWriter, _ *http.Request) {
	pemBytes, err := p.mgr.CACertPEM()
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/x-pem-file")
	w.Header().Set("Content-Disposition", `attachment; filename="rocket-mitm-ca.pem"`)
	_, _ = w.Write(pemBytes)
}

func (p *CAPortal) handleAndroid(w http.ResponseWriter, _ *http.Request) {
	name, pemBytes, err := p.mgr.AndroidCertPEM()
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/x-pem-file")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s"`, name))
	_, _ = w.Write(pemBytes)
}

type portalIP struct {
	iface string
	ip    string
	rank  int
}

func listPortalIPs() []portalIP {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil
	}
	var out []portalIP
	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			ipNet, ok := a.(*net.IPNet)
			if !ok || ipNet.IP == nil {
				continue
			}
			ip4 := ipNet.IP.To4()
			if ip4 == nil || ip4.IsLoopback() || ip4.IsLinkLocalUnicast() {
				continue
			}
			// 跳过 FakeIP / TUN (198.18.0.0/15) 与 CGNAT (100.64.0.0/10 尾部保留给 Tailscale 但常见内网还是 192.168/10/172)
			if ip4[0] == 198 && (ip4[1] == 18 || ip4[1] == 19) {
				continue
			}
			rank := 3
			switch {
			case ip4[0] == 192 && ip4[1] == 168:
				rank = 0
			case ip4[0] == 10:
				rank = 1
			case ip4[0] == 172 && ip4[1] >= 16 && ip4[1] <= 31:
				rank = 2
			}
			out = append(out, portalIP{
				iface: iface.Name,
				ip:    ip4.String(),
				rank:  rank,
			})
		}
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].rank != out[j].rank {
			return out[i].rank < out[j].rank
		}
		return out[i].ip < out[j].ip
	})
	return out
}
