package rvstore

import "strings"

// MitmMapRemoteRule Map Remote：匹配 From，改写到 To。
// 空字段表示通配（From）或保留原值（To）。Path 以 * 结尾表示前缀匹配。
type MitmMapRemoteRule struct {
	ID           string `json:"id,omitempty"`
	Enabled      bool   `json:"enabled"`
	FromProto    string `json:"from_proto,omitempty"`
	FromHost     string `json:"from_host,omitempty"`
	FromPort     string `json:"from_port,omitempty"`
	FromPath     string `json:"from_path,omitempty"`
	FromQuery    string `json:"from_query,omitempty"`
	ToProto      string `json:"to_proto,omitempty"`
	ToHost       string `json:"to_host,omitempty"`
	ToPort       string `json:"to_port,omitempty"`
	ToPath       string `json:"to_path,omitempty"`
	ToQuery      string `json:"to_query,omitempty"`
	PreserveHost bool   `json:"preserve_host,omitempty"` // 保留原 Host 头
	Note         string `json:"note,omitempty"`
}

// MitmRewriteRule 轻量改包/Mock/拦截规则（按顺序匹配）。
type MitmRewriteRule struct {
	ID            string            `json:"id,omitempty"`
	Enabled       bool              `json:"enabled"`
	Note          string            `json:"note,omitempty"`
	Method        string            `json:"method,omitempty"` // 空表示匹配任意方法
	Host          string            `json:"host,omitempty"`   // 精确、后缀或 *.domain；空表示匹配任意
	Path          string            `json:"path,omitempty"`   // 空=任意；* 结尾=前缀；否则精确
	Action        string            `json:"action"`           // mock | block | modify_request | modify_response
	StatusCode    int               `json:"status_code,omitempty"`
	DelayMs       int               `json:"delay_ms,omitempty"`
	SetHeaders    map[string]string `json:"set_headers,omitempty"`
	RemoveHeaders []string          `json:"remove_headers,omitempty"`
	ReplaceBody   string            `json:"replace_body,omitempty"`
	FindText      string            `json:"find_text,omitempty"`
	ReplaceText   string            `json:"replace_text,omitempty"`
}

// MitmReportConfig 命中规则后的异步 HTTP 上报配置。
type MitmReportConfig struct {
	Enabled     bool     `json:"enabled"`
	Endpoint    string   `json:"endpoint,omitempty"`
	Tag         string   `json:"tag,omitempty"`
	Secret      string   `json:"secret,omitempty"`     // 持久化密钥；HTTP 读取时清空
	HasSecret   bool     `json:"has_secret,omitempty"` // 仅响应：磁盘上已有密钥，不落盘
	Hosts       []string `json:"hosts,omitempty"`      // 仅上报匹配的 host；空表示全量
	IncludeBody bool     `json:"include_body,omitempty"`
}

// MitmHostCertRule 特定域名使用指定证书（含私钥）作为服务端证；未命中仍走全局 CA 现签。
type MitmHostCertRule struct {
	ID      string `json:"id,omitempty"`
	Enabled bool   `json:"enabled"`
	Host    string `json:"host"`              // 匹配 SNI：精确或后缀（如 example.com 匹配 a.example.com）
	CertPEM string `json:"cert_pem"`          // CERTIFICATE PEM（可多段链）
	KeyPEM  string `json:"key_pem,omitempty"` // PRIVATE KEY PEM；API 读出时清空
	HasKey  bool   `json:"has_key,omitempty"` // 仅响应：磁盘上已有私钥，不落盘
	Note    string `json:"note,omitempty"`
}

// MitmProfile 出口透明抓包与规则配置（零端口监听），默认关闭。
type MitmProfile struct {
	Enabled      bool                `json:"enabled"`
	OutboundTags []string            `json:"outbound_tags,omitempty"` // 白名单出口 tag（如 server183, sr_jiang）
	Hosts        []string            `json:"hosts,omitempty"`         // 可选域名进一步收窄；空=该出口全部 HTTP/HTTPS
	SslInsecure  bool                `json:"ssl_insecure,omitempty"`
	SSLMode      string              `json:"ssl_mode,omitempty"`      // exclude（默认黑名单排除）| include（仅解密白名单）
	IncludeHosts []string            `json:"include_hosts,omitempty"` // ssl_mode=include 时生效
	IgnoreHosts  []string            `json:"ignore_hosts,omitempty"`  // 手动不解密 host
	MediaBypass  bool                `json:"media_bypass,omitempty"`  // 一键绕行常见媒体 CDN（不解密、隧道直通）
	MapRemote    []MitmMapRemoteRule `json:"map_remote,omitempty"`
	RewriteRules []MitmRewriteRule   `json:"rewrite_rules,omitempty"`
	HostCerts    []MitmHostCertRule  `json:"host_certs,omitempty"` // 按域名指定服务端证书
	Report       MitmReportConfig    `json:"report,omitempty"`
}

// MediaBypassHosts 开启「媒体绕行」时并入不解密列表（后缀匹配）。
func MediaBypassHosts() []string {
	return []string{
		"qpic.cn",
		"qlogo.cn",
		"gtimg.cn",
		"idqqimg.com",
		"v.qq.com",
		"video.qq.com",
		"tc.qq.com",
		"wxs.qq.com",
		"servicewechat.com",
		"weixin.qq.com",
		"wx.qq.com",
		"wechat.com",
	}
}

// SystemPinnedBypassHosts 内置始终绕过解密的系统/强证书固定域名（如 Apple / iCloud），不随本地开关关闭而解密。
func SystemPinnedBypassHosts() []string {
	return []string{
		"apple.com",
		"apple.com.cn",
		"icloud.com",
		"icloud.com.cn",
		"icloud-content.com",
		"apple-cloudkit.com",
		"apple-dns.net",
		"aaplimg.com",
		"cdn-apple.com",
		"mzstatic.com",
		"me.com",
		"push-apple.com.akadns.net",
	}
}

func DefaultMitmProfile() MitmProfile {
	return MitmProfile{
		Enabled:      false,
		OutboundTags: []string{},
		Hosts:        []string{},
		SSLMode:      "exclude",
		IncludeHosts: []string{},
		IgnoreHosts: []string{
			"localhost",
			"127.0.0.1",
			"::1",
		},
		MediaBypass:  false,
		RewriteRules: []MitmRewriteRule{},
		Report:       MitmReportConfig{Hosts: []string{}},
	}
}

func normalizeMitmProfile(p MitmProfile) MitmProfile {
	d := DefaultMitmProfile()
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
	if p.MapRemote == nil {
		p.MapRemote = []MitmMapRemoteRule{}
	}
	if p.RewriteRules == nil {
		p.RewriteRules = []MitmRewriteRule{}
	} else {
		for i := range p.RewriteRules {
			if p.RewriteRules[i].DelayMs < 0 {
				p.RewriteRules[i].DelayMs = 0
			} else if p.RewriteRules[i].DelayMs > 30000 {
				p.RewriteRules[i].DelayMs = 30000
			}
		}
	}
	if p.HostCerts == nil {
		p.HostCerts = []MitmHostCertRule{}
	}
	p.Report.HasSecret = false
	if p.Report.Hosts == nil {
		p.Report.Hosts = []string{}
	}
	return p
}

func cloneRewriteRule(r MitmRewriteRule) MitmRewriteRule {
	out := r
	if r.SetHeaders != nil {
		out.SetHeaders = make(map[string]string, len(r.SetHeaders))
		for k, v := range r.SetHeaders {
			out.SetHeaders[k] = v
		}
	}
	if r.RemoveHeaders != nil {
		out.RemoveHeaders = append([]string(nil), r.RemoveHeaders...)
	}
	return out
}

func cloneReportConfig(r MitmReportConfig) MitmReportConfig {
	out := r
	if r.Hosts != nil {
		out.Hosts = append([]string(nil), r.Hosts...)
	} else {
		out.Hosts = []string{}
	}
	return out
}

func (p MitmProfile) Clone() MitmProfile {
	out := MitmProfile{
		Enabled:     p.Enabled,
		SslInsecure: p.SslInsecure,
		SSLMode:     p.SSLMode,
		MediaBypass: p.MediaBypass,
		Report:      cloneReportConfig(p.Report),
	}
	if p.OutboundTags != nil {
		out.OutboundTags = append([]string(nil), p.OutboundTags...)
	} else {
		out.OutboundTags = []string{}
	}
	if p.Hosts != nil {
		out.Hosts = append([]string(nil), p.Hosts...)
	} else {
		out.Hosts = []string{}
	}
	if p.IncludeHosts != nil {
		out.IncludeHosts = append([]string(nil), p.IncludeHosts...)
	} else {
		out.IncludeHosts = []string{}
	}
	if p.IgnoreHosts != nil {
		out.IgnoreHosts = append([]string(nil), p.IgnoreHosts...)
	}
	if p.MapRemote != nil {
		out.MapRemote = append([]MitmMapRemoteRule(nil), p.MapRemote...)
	} else {
		out.MapRemote = []MitmMapRemoteRule{}
	}
	if p.RewriteRules != nil {
		out.RewriteRules = make([]MitmRewriteRule, len(p.RewriteRules))
		for i, r := range p.RewriteRules {
			out.RewriteRules[i] = cloneRewriteRule(r)
		}
	} else {
		out.RewriteRules = []MitmRewriteRule{}
	}
	if p.HostCerts != nil {
		out.HostCerts = append([]MitmHostCertRule(nil), p.HostCerts...)
	} else {
		out.HostCerts = []MitmHostCertRule{}
	}
	return out
}

// EffectiveIgnoreHosts 手动列表 + 内置强 Pinning 域名（Apple/iCloud）+（可选）媒体绕行。
func (p MitmProfile) EffectiveIgnoreHosts() []string {
	seen := map[string]struct{}{}
	var out []string
	add := func(h string) {
		h = strings.ToLower(strings.TrimSpace(h))
		if h == "" {
			return
		}
		if _, ok := seen[h]; ok {
			return
		}
		seen[h] = struct{}{}
		out = append(out, h)
	}
	for _, h := range p.IgnoreHosts {
		add(h)
	}
	for _, h := range SystemPinnedBypassHosts() {
		add(h)
	}
	if p.MediaBypass {
		for _, h := range MediaBypassHosts() {
			add(h)
		}
	}
	return out
}
