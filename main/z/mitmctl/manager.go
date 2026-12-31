package mitmctl

import (
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"

	gocert "github.com/lqqyt2423/go-mitmproxy/cert"
	coredns "github.com/v2fly/v2ray-core/v5/app/dns"
	"github.com/v2fly/v2ray-core/v5/app/proxyman/outbound"
	"github.com/v2fly/v2ray-core/v5/main/z/rvstore"
	"github.com/v2fly/v2ray-core/v5/main/z/sirillm"
)

// Status 出口抓包运行态。
type Status struct {
	Running      bool        `json:"running"`
	Enabled      bool        `json:"enabled"`
	OutboundTags []string    `json:"outbound_tags,omitempty"`
	TappedCount  uint64      `json:"tapped_count"`
	FlowCount    int         `json:"flow_count"`
	SslInsecure  bool        `json:"ssl_insecure,omitempty"`
	SSLMode      string      `json:"ssl_mode,omitempty"`
	CACertPath   string      `json:"ca_cert_path,omitempty"`
	Error        string      `json:"error,omitempty"`
	Report       ReportStats `json:"report"`
}

type Manager struct {
	mu          sync.Mutex
	reportAddon *ReportAddon
	egressTap   *EgressTapEngine
	profile     rvstore.MitmProfile
	running     bool
	lastErr     string
	flows       *FlowStore
	portal      *CAPortal
}

var defaultMgr = &Manager{flows: NewFlowStore(defaultFlowCap)}

func Default() *Manager { return defaultMgr }

func CertDir() string {
	return filepath.Join(rvstore.ConfigDir(), "mitm")
}

func CACertPath() string {
	return filepath.Join(CertDir(), caCertPEM)
}

func (m *Manager) Flows() *FlowStore {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.flows == nil {
		m.flows = NewFlowStore(defaultFlowCap)
	}
	return m.flows
}

func (m *Manager) Profile() rvstore.MitmProfile {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.running && m.profile.SSLMode == "" {
		return rvstore.DefaultMitmProfile()
	}
	return m.profile.Clone()
}

func (m *Manager) Status() Status {
	m.mu.Lock()
	defer m.mu.Unlock()
	flowCount := 0
	if m.flows != nil {
		flowCount = m.flows.Len()
	}
	var reportStats ReportStats
	if m.reportAddon != nil {
		reportStats = m.reportAddon.Stats()
	} else if m.profile.Report.Enabled {
		reportStats = ReportStats{
			Enabled:  strings.TrimSpace(m.profile.Report.Endpoint) != "",
			Endpoint: strings.TrimSpace(m.profile.Report.Endpoint),
		}
	}
	mode := m.profile.SSLMode
	if mode == "" {
		mode = "exclude"
	}
	return Status{
		Running:      m.running && m.egressTap.Active(),
		Enabled:      m.profile.Enabled,
		OutboundTags: m.egressTap.Tags(),
		TappedCount:  m.egressTap.TappedCount(),
		FlowCount:    flowCount,
		SslInsecure:  m.profile.SslInsecure,
		SSLMode:      mode,
		CACertPath:   CACertPath(),
		Error:        m.lastErr,
		Report:       reportStats,
	}
}

// Apply 按配置启停唯一出口抓包引擎（零端口监听）。
func (m *Manager) Apply(profile rvstore.MitmProfile) error {
	profile = normalizeProfile(profile)

	m.mu.Lock()
	if m.flows == nil {
		m.flows = NewFlowStore(defaultFlowCap)
	}
	flows := m.flows
	if err := m.stopLocked(); err != nil {
		m.lastErr = err.Error()
		m.mu.Unlock()
		return err
	}
	m.profile = profile
	m.lastErr = ""

	wantGeneral := profile.Enabled && len(profile.OutboundTags) > 0
	wantSiri := sirillm.Default().Enabled()
	if wantSiri {
		coredns.SetBypassDomainExcluder(func(domain string) bool {
			return sirillm.Default().Enabled() && sirillm.IsSiriHost(strings.TrimSuffix(domain, "."))
		})
	} else {
		coredns.SetBypassDomainExcluder(nil)
	}
	if !wantGeneral && !wantSiri {
		m.mu.Unlock()
		return nil
	}

	ca, err := newCAForProfile(profile)
	if err != nil {
		m.lastErr = err.Error()
		m.mu.Unlock()
		return err
	}

	recorder := NewRecorderAddon(flows)
	reporter := NewReportAddon(profile.Report, flows)
	mapRemote := NewMapRemoteAddon(profile.MapRemote, flows)
	rewriter := NewRewriteAddon(profile.RewriteRules, flows, func(f *Flow) {
		recorder.Response(f)
		reporter.EnqueueFlow(f)
	})
	tap := NewEgressTapEngine(profile, ca, flows, mapRemote, rewriter, recorder, reporter)
	tap.SetSiriLLM(sirillm.Default())
	m.reportAddon = reporter
	m.egressTap = tap
	m.running = tap.Active()
	if m.running {
		outbound.SetEgressTap(tap.ShouldTap, tap.Handle)
		_ = syncDeviceCAFiles()
	}
	m.mu.Unlock()
	return nil
}

// ApplySiriLLM 更新 Siri 大模型配置并同步启停透明出口劫持。
func (m *Manager) ApplySiriLLM(profile rvstore.SiriLLMProfile) error {
	sirillm.Default().Apply(profile)
	return m.Apply(m.Profile())
}

func (m *Manager) Stop() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	err := m.stopLocked()
	if err != nil {
		m.lastErr = err.Error()
	} else {
		m.lastErr = ""
	}
	return err
}

func (m *Manager) Enable() error {
	m.mu.Lock()
	p := m.profile.Clone()
	m.mu.Unlock()
	p = normalizeProfile(p)
	p.Enabled = true
	return m.Apply(p)
}

func (m *Manager) Disable() error {
	m.mu.Lock()
	p := m.profile.Clone()
	m.mu.Unlock()
	p = normalizeProfile(p)
	p.Enabled = false
	return m.Apply(p)
}

// CACertPEM 返回干净的 CA 证书 PEM（无 PKCS12 bag 头，便于 macOS/iOS 解析）。
func (m *Manager) CACertPEM() ([]byte, error) {
	cert, err := m.loadCACertificate()
	if err != nil {
		return nil, err
	}
	return encodeCertPEM(cert), nil
}

// CACertDER 返回 DER（iOS 隔空投送 / 安装请用 .cer）。
func (m *Manager) CACertDER() ([]byte, error) {
	cert, err := m.loadCACertificate()
	if err != nil {
		return nil, err
	}
	if err := validateMITMRootCA(cert); err != nil {
		return nil, fmt.Errorf("当前 CA 不适合安装到设备: %w（请点「重置为内置 CA」后再下载）", err)
	}
	_ = writeCertOnlyFiles(cert.Raw)
	return append([]byte(nil), cert.Raw...), nil
}

func (m *Manager) loadCACertificate() (*x509.Certificate, error) {
	for _, path := range []string{CACertPath(), filepath.Join(CertDir(), caCertCER), CABundlePath()} {
		data, err := os.ReadFile(path)
		if err != nil || len(data) == 0 {
			continue
		}
		if cert, err := parseCertificateBytes(data); err == nil {
			return cert, nil
		}
	}
	if err := os.MkdirAll(CertDir(), 0755); err != nil {
		return nil, err
	}
	ca, err := gocert.NewSelfSignCA(CertDir())
	if err != nil {
		return nil, fmt.Errorf("初始化内置 CA 失败: %w", err)
	}
	root := ca.GetRootCA()
	_ = writeCertOnlyFiles(root.Raw)
	return root, nil
}

func parseCertificateBytes(data []byte) (*x509.Certificate, error) {
	rest := data
	for {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		if block.Type == "CERTIFICATE" {
			return x509.ParseCertificate(block.Bytes)
		}
	}
	if len(data) > 16 && data[0] == 0x30 {
		return x509.ParseCertificate(data)
	}
	return nil, fmt.Errorf("未找到证书")
}

// writeCertOnlyFiles 写干净 PEM + DER .cer（iOS 认 DER）。
func writeCertOnlyFiles(certDER []byte) error {
	if _, err := x509.ParseCertificate(certDER); err != nil {
		return fmt.Errorf("证书 DER 无效: %w", err)
	}
	rvstore.EnsureUserOwned(CertDir())
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certDER})
	if err := os.WriteFile(CACertPath(), pemBytes, 0644); err != nil {
		return err
	}
	rvstore.EnsureUserOwned(CACertPath())
	cerPath := filepath.Join(CertDir(), caCertCER)
	if err := os.WriteFile(cerPath, certDER, 0644); err != nil {
		return err
	}
	rvstore.EnsureUserOwned(cerPath)
	return nil
}

// syncDeviceCAFiles 把当前磁盘 CA 洗成无 bag 头的 PEM + 真 DER .cer。
func syncDeviceCAFiles() error {
	for _, path := range []string{CACertPath(), filepath.Join(CertDir(), caCertCER), CABundlePath()} {
		data, err := os.ReadFile(path)
		if err != nil || len(data) == 0 {
			continue
		}
		cert, err := parseCertificateBytes(data)
		if err != nil {
			continue
		}
		return writeCertOnlyFiles(cert.Raw)
	}
	return fmt.Errorf("无可用 CA 文件可同步")
}

func ShouldInterceptHost(host string, profile rvstore.MitmProfile) bool {
	ignore := profile.EffectiveIgnoreHosts()
	if strings.EqualFold(strings.TrimSpace(profile.SSLMode), "include") {
		return matchHost(host, profile.IncludeHosts) && !matchHost(host, ignore)
	}
	return !matchHost(host, ignore)
}

func newCAForProfile(profile rvstore.MitmProfile) (gocert.CA, error) {
	caDir := CertDir()
	if err := os.MkdirAll(caDir, 0755); err != nil {
		return nil, err
	}
	base, err := gocert.NewSelfSignCA(caDir)
	if err != nil {
		return nil, err
	}
	if len(profile.HostCerts) > 0 {
		hostCerts := append([]rvstore.MitmHostCertRule(nil), profile.HostCerts...)
		for _, r := range hostCerts {
			if r.Enabled && strings.TrimSpace(r.Host) != "" && strings.TrimSpace(r.CertPEM) != "" && strings.TrimSpace(r.KeyPEM) != "" {
				return NewHostCertCA(base, hostCerts)
			}
		}
	}
	return base, nil
}

func (m *Manager) stopLocked() error {
	outbound.ClearEgressTap()
	if m.egressTap != nil {
		m.egressTap.Close()
		m.egressTap = nil
	}
	if m.reportAddon != nil {
		_ = m.reportAddon.Close()
		m.reportAddon = nil
	}
	m.running = false
	return nil
}

func normalizeProfile(p rvstore.MitmProfile) rvstore.MitmProfile {
	d := rvstore.DefaultMitmProfile()
	if p.OutboundTags == nil {
		p.OutboundTags = []string{}
	}
	if p.Hosts == nil {
		p.Hosts = []string{}
	}
	switch strings.ToLower(strings.TrimSpace(p.SSLMode)) {
	case "include":
		p.SSLMode = "include"
	default:
		p.SSLMode = "exclude"
	}
	if p.IncludeHosts == nil {
		p.IncludeHosts = []string{}
	}
	if p.IgnoreHosts == nil {
		p.IgnoreHosts = append([]string(nil), d.IgnoreHosts...)
	}
	if p.RewriteRules == nil {
		p.RewriteRules = []rvstore.MitmRewriteRule{}
	}
	if p.Report.Hosts == nil {
		p.Report.Hosts = []string{}
	}
	return p
}

func matchHost(host string, patterns []string) bool {
	h := host
	if hh, _, err := net.SplitHostPort(host); err == nil {
		h = hh
	}
	h = strings.ToLower(strings.TrimSpace(h))
	for _, raw := range patterns {
		p := strings.ToLower(strings.TrimSpace(raw))
		if strings.HasPrefix(p, "*.") {
			p = strings.TrimPrefix(p, "*.")
		}
		if p == "" {
			continue
		}
		if h == p || strings.HasSuffix(h, "."+p) {
			return true
		}
	}
	return false
}

func encodeCertPEM(cert *x509.Certificate) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw})
}
