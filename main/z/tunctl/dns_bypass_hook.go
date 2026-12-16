package tunctl

import (
	"net"
	"strings"

	coredns "github.com/v2fly/v2ray-core/v5/app/dns"
)

// ConfigureChinaDNSBypassHook DNS 解析到国内 A 记录时预置 OS bypass。
// 通用 A 记录钩子仍只处理 geoip:cn。海外直连不在 DNS 阶段绕行，避免把之后会被路由送到代理的真实 IP 提前放出 TUN。
func ConfigureChinaDNSBypassHook(enabled bool) {
	if !enabled {
		coredns.SetChinaBypassIPHook(nil)
		return
	}
	coredns.SetChinaBypassIPHook(func(ips []net.IP) {
		for _, ip := range ips {
			EnsureChinaBypassIP(ip)
		}
	})
}

// ConfigureExtraBypassDomains 额外绕行域名解析出的 IP 都写系统绕行，不限国内地址。
func ConfigureExtraBypassDomains(domains []string) {
	patterns := normalizeBypassPatterns(domains)
	if len(patterns) == 0 {
		coredns.SetExtraBypassAHook(nil)
		return
	}
	coredns.SetExtraBypassAHook(func(domain string, ips []net.IP) {
		if !matchesNormalizedBypassDomain(domain, patterns) {
			return
		}
		for _, ip := range ips {
			EnsureExtraBypassIP(ip)
		}
	})
}

func normalizeBypassPatterns(domains []string) []string {
	seen := make(map[string]struct{}, len(domains))
	out := make([]string, 0, len(domains))
	for _, pattern := range domains {
		pattern = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(pattern)), ".")
		if pattern == "" {
			continue
		}
		if _, dup := seen[pattern]; dup {
			continue
		}
		seen[pattern] = struct{}{}
		out = append(out, pattern)
	}
	return out
}

func matchesBypassDomain(host string, patterns []string) bool {
	return matchesNormalizedBypassDomain(host, normalizeBypassPatterns(patterns))
}

func matchesNormalizedBypassDomain(host string, normalizedPatterns []string) bool {
	host = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
	if host == "" {
		return false
	}
	for _, pattern := range normalizedPatterns {
		if host == pattern || strings.HasSuffix(host, "."+pattern) {
			return true
		}
	}
	return false
}
