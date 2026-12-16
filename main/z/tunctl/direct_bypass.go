package tunctl

import (
	"encoding/json"
	"net/netip"
	"strings"
)

// DirectBypassSet 从 routing.rules 中 direct/freedom 规则推导的 TUN 绕行集。
type DirectBypassSet struct {
	Prefixes []netip.Prefix
	Hosts    []string
}

func deriveDirectBypassSet(raw, tunTag string) DirectBypassSet {
	tunTag = strings.TrimSpace(tunTag)
	if tunTag == "" {
		tunTag = "tun-in"
	}
	var doc struct {
		Routing struct {
			Rules []routingRule `json:"rules"`
		} `json:"routing"`
	}
	if err := json.Unmarshal([]byte(raw), &doc); err != nil {
		return DirectBypassSet{}
	}

	seenPrefix := make(map[netip.Prefix]struct{})
	seenHost := make(map[string]struct{})
	var out DirectBypassSet

	for _, rule := range doc.Routing.Rules {
		if !ruleMatchesTunInbound(rule.InboundTag, tunTag) {
			continue
		}
		if !isDirectOutbound(rule.OutboundTag) {
			continue
		}
		for _, token := range collectIPTokens(rule.IP) {
			token = strings.TrimSpace(token)
			if token == "" {
				continue
			}
			lower := strings.ToLower(token)
			// geoip:* 不得塞进 RouteExcludes：gvisor 对 ErrBypass 会 RST（国内站
			// ERR_CONNECTION_REFUSED）。国内 IP 靠 DNS hook / 出站 prepare 增量 OS 绕行，
			// TCP 本身进 userspace freedom。显式 CIDR/主机仍可进 exclude。
			if strings.HasPrefix(lower, "geoip:") {
				continue
			}
			if p, ok := parseIPTokenPrefix(token); ok {
				appendDirectPrefix(&out, seenPrefix, p)
			}
		}
		var domainHosts []string
		for _, field := range []json.RawMessage{rule.Domain, rule.Domains} {
			for _, token := range collectIPTokens(field) {
				if host := extractExplicitHostname(token); host != "" {
					domainHosts = append(domainHosts, host)
				}
			}
		}
		for _, host := range uniqueNonEmptyStrings(domainHosts) {
			if _, ok := seenHost[host]; ok {
				continue
			}
			seenHost[host] = struct{}{}
			out.Hosts = append(out.Hosts, host)
		}
	}
	return out
}

func appendDirectPrefix(out *DirectBypassSet, seen map[netip.Prefix]struct{}, p netip.Prefix) {
	if !p.IsValid() {
		return
	}
	p = p.Masked()
	if _, ok := seen[p]; ok {
		return
	}
	seen[p] = struct{}{}
	out.Prefixes = append(out.Prefixes, p)
}

func extractExplicitHostname(token string) string {
	token = strings.TrimSpace(token)
	if token == "" {
		return ""
	}
	host := token
	if idx := strings.Index(token, ":"); idx >= 0 {
		prefix := strings.ToLower(token[:idx])
		switch prefix {
		case "domain", "full":
			host = strings.TrimSpace(token[idx+1:])
		default:
			return ""
		}
	}
	host = strings.TrimSuffix(strings.ToLower(host), ".")
	if host == "" || strings.Contains(host, ":") || strings.ContainsAny(host, "*[]()|\\^$ ?/\t") {
		return ""
	}
	if _, err := netip.ParseAddr(host); err == nil {
		return ""
	}
	if !strings.Contains(host, ".") {
		return ""
	}
	return host
}
