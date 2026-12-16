package tunctl

import (
	"encoding/json"
	"strings"
)

// ProxyRuleSet 从 routing.rules 推导的 tun-in 代理匹配范围。
type ProxyRuleSet struct {
	Domains     []string
	Geosites    []string
	HasGeosite  bool
	HasGeoIP    bool
	HasCatchAll bool
}

// ProxyRuleSummary 给诊断与 UI 展示的 TUN 代理规则概览。
type ProxyRuleSummary struct {
	HasTUNService bool
	TunTag        string
	DomainCount   int
	Geosites      []string
	HasGeoIP      bool
	HasCatchAll   bool
	Valid         bool
}

// InspectProxyRules 解析 owner 配置里的 TUN 服务与代理分流规则摘要。
func InspectProxyRules(raw string) ProxyRuleSummary {
	hasSvc := HasTUNService(raw)
	if !hasSvc || strings.TrimSpace(raw) == "" {
		return ProxyRuleSummary{}
	}
	params := ParseTUNParams(raw)
	set := deriveProxyRuleSet(raw, params.Tag)
	return ProxyRuleSummary{
		HasTUNService: true,
		TunTag:        params.Tag,
		DomainCount:   len(set.Domains),
		Geosites:      append([]string(nil), set.Geosites...),
		HasGeoIP:      set.HasGeoIP,
		HasCatchAll:   set.HasCatchAll,
		Valid:         !set.empty(),
	}
}

func deriveProxyRuleSet(raw, tunTag string) ProxyRuleSet {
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
		return ProxyRuleSet{}
	}

	seen := make(map[string]struct{})
	var out ProxyRuleSet
	for _, rule := range doc.Routing.Rules {
		if !ruleMatchesTunInbound(rule.InboundTag, tunTag) {
			continue
		}
		if !isProxyOutbound(rule.OutboundTag) {
			continue
		}
		domains := append(collectIPTokens(rule.Domain), collectIPTokens(rule.Domains)...)
		for _, token := range domains {
			out.addDomainToken(token, seen)
		}
		ips := collectIPTokens(rule.IP)
		for _, token := range ips {
			token = strings.TrimSpace(token)
			if token == "" {
				continue
			}
			lower := strings.ToLower(token)
			if strings.HasPrefix(lower, "geoip:") {
				out.HasGeoIP = true
			} else if lower != "198.18.0.0/15" && lower != "198.18.0.0/16" {
				out.HasGeoIP = true
			}
		}
		// 仅当未指定任何过滤条件（domain/ip/port/network/protocol/source/user/attrs）时才视为 catch-all。
		if len(domains) == 0 && len(ips) == 0 &&
			!hasRawValue(rule.Port) &&
			!hasRawValue(rule.Network) &&
			!hasRawValue(rule.Protocol) &&
			!hasRawValue(rule.Source) &&
			!hasRawValue(rule.User) &&
			!hasRawValue(rule.Attrs) {
			out.HasCatchAll = true
		}
	}
	return out
}

func (p *ProxyRuleSet) addDomainToken(token string, seen map[string]struct{}) {
	token = strings.TrimSpace(token)
	if token == "" {
		return
	}
	lower := strings.ToLower(token)
	if strings.HasPrefix(lower, "geosite:") {
		p.HasGeosite = true
		if name := strings.TrimSpace(token[len("geosite:"):]); name != "" {
			p.Geosites = append(p.Geosites, name)
		}
	}
	if _, ok := seen[lower]; ok {
		return
	}
	seen[lower] = struct{}{}
	p.Domains = append(p.Domains, token)
}

func (p ProxyRuleSet) empty() bool {
	return len(p.Domains) == 0 && len(p.Geosites) == 0 && !p.HasGeoIP && !p.HasCatchAll
}

// explicitHostnames 返回可做 DNS 解析的显式主机名（不含 geosite/geoip token）。
func (p ProxyRuleSet) explicitHostnames() []string {
	var out []string
	for _, token := range p.Domains {
		lower := strings.ToLower(strings.TrimSpace(token))
		if strings.HasPrefix(lower, "geosite:") || strings.HasPrefix(lower, "geoip:") {
			continue
		}
		host := token
		if idx := strings.Index(token, ":"); idx > 0 {
			prefix := strings.ToLower(token[:idx])
			switch prefix {
			case "domain", "full", "regexp":
				host = strings.TrimSpace(token[idx+1:])
			}
		}
		if host == "" || strings.Contains(host, "*") {
			continue
		}
		out = append(out, host)
	}
	return uniqueNonEmptyStrings(out)
}

func isProxyOutbound(tag string) bool {
	tag = strings.TrimSpace(tag)
	return tag != "" && !isDirectOutbound(tag) && !isBlockOutbound(tag)
}
