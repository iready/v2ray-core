package localadmin

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"sort"
	"strconv"
	"strings"

	"github.com/gin-gonic/gin"
	"github.com/v2fly/v2ray-core/v5/app/tun/singtun"
	"github.com/v2fly/v2ray-core/v5/main/z/configmerge"
	"github.com/v2fly/v2ray-core/v5/main/z/rocket"
	"github.com/v2fly/v2ray-core/v5/main/z/rvstore"
	"github.com/v2fly/v2ray-core/v5/main/z/tunctl"
	"github.com/v2fly/v2ray-core/v5/main/z/wire"
)

// TunTopologyBypass 绕行摘要（对齐前端 TunTopology.bypass）。
type TunTopologyBypass struct {
	RocketServer            bool     `json:"rocket_server"`
	RocketHosts             []string `json:"rocket_hosts,omitempty"`
	LAN                     bool     `json:"lan"`
	Loopback                bool     `json:"loopback"`
	CNDNSHosts              []string `json:"cn_dns_hosts,omitempty"`
	OutboundHostsCount      int      `json:"outbound_hosts_count"`
	ExtraHosts              []string `json:"extra_hosts,omitempty"`
	TrueResolveDomainsCount int      `json:"true_resolve_domains_count"`
}

// TunTopologyDNS DNS 分流摘要（对齐前端 TunTopology.dns）。
type TunTopologyDNS struct {
	QueryStrategy       string   `json:"query_strategy"`
	FakeDNSPool         string   `json:"fakedns_pool"`
	CNResolvers         []string `json:"cn_resolvers"`
	FakeDNSDomainsCount int      `json:"fakedns_domains_count"`
	FakeDNSSample       []string `json:"fakedns_sample,omitempty"`
	RemoteResolver      string   `json:"remote_resolver,omitempty"`
	RemoteViaProxy      bool     `json:"remote_via_proxy"`
}

// TunTopologyRuleSummary 路由规则摘要（对齐前端 TunTopology.rules_summary）。
type TunTopologyRuleSummary struct {
	ProxyRuleCount    int      `json:"proxy_rule_count"`
	ProxyDomainTokens int      `json:"proxy_domain_tokens"`
	DirectRuleCount   int      `json:"direct_rule_count"`
	BlockQUIC         bool     `json:"block_quic"`
	OutboundsUsed     []string `json:"outbounds_used,omitempty"`
}

// TunTopology TUN 拓扑与分流总览响应。
type TunTopology struct {
	TunEnabled           bool                   `json:"tun_enabled"`
	TunUse               bool                   `json:"tun_use"`
	OwnerKey             string                 `json:"owner_key,omitempty"`
	BindInterface        string                 `json:"bind_interface,omitempty"`
	TunIPv4              string                 `json:"tun_ipv4,omitempty"`
	RoutingMode          string                 `json:"routing_mode"`
	CatchAllOutbound     string                 `json:"catch_all_outbound,omitempty"`
	PrimaryProxyOutbound string                 `json:"primary_proxy_outbound,omitempty"`
	Bypass               TunTopologyBypass      `json:"bypass"`
	DNS                  TunTopologyDNS         `json:"dns"`
	RulesSummary         TunTopologyRuleSummary `json:"rules_summary"`
}

type tunTopologyCtx struct {
	profile     rvstore.TunProfile
	wireAddr    string
	ownerKey    string
	ownerMerged string
	tunTag      string
	tunIPv4     string
	mergedJSONs []string
	plan        tunctl.BypassPlan
	doc         map[string]any
	outbounds   map[string]string // tag -> protocol (lowercased)
}

func (h *Handler) buildTunTopologyContext() (tunTopologyCtx, error) {
	cfg, profile, _, _, err := h.loadServerConfigSource()
	if err != nil {
		return tunTopologyCtx{}, err
	}
	wireAddr := ""
	if h.hooks.GetConfig != nil {
		wireAddr = h.hooks.GetConfig().ResolvedAddr()
	}

	previewProfile := profile.Clone()
	previewProfile.Use = true
	ownerKey, _ := rocket.ResolveTunOwner(previewProfile, cfg.Config)

	var mergedJSONs []string
	ownerMerged := ""
	for _, item := range cfg.Config {
		if item == nil || strings.TrimSpace(item.Config) == "" {
			continue
		}
		isOwner := ownerKey != "" && item.Key == ownerKey
		var merged string
		if isOwner {
			merged = applyPreviewTunOwnerMerge(item.Config, previewProfile)
			ownerMerged = merged
		} else {
			m, mErr := configmerge.ApplyTunProfileNonOwner(item.Config, previewProfile)
			if mErr != nil {
				m = item.Config
			}
			merged = m
		}
		mergedJSONs = append(mergedJSONs, merged)
	}

	plan := tunctl.BuildBypassPlan(previewProfile, wireAddr, mergedJSONs...)
	ctx := tunTopologyCtx{
		profile:     profile,
		wireAddr:    wireAddr,
		ownerKey:    ownerKey,
		ownerMerged: ownerMerged,
		mergedJSONs: mergedJSONs,
		plan:        plan,
		outbounds:   make(map[string]string),
	}
	if ownerMerged != "" {
		var doc map[string]any
		if json.Unmarshal([]byte(ownerMerged), &doc) == nil {
			ctx.doc = doc
			ctx.tunTag = docTunTag(doc)
			ctx.tunIPv4 = docTunIPv4(doc)
			ctx.outbounds = docOutboundProtocols(doc)
		}
	}
	if ctx.tunTag == "" {
		ctx.tunTag = "tun-in"
	}
	return ctx, nil
}

func applyPreviewTunOwnerMerge(raw string, profile rvstore.TunProfile) string {
	merged, err := configmerge.ApplyTunProfile(raw, profile)
	if err != nil {
		merged = raw
	}
	if m, err := configmerge.ApplyTunOwnerPolicy(merged); err == nil {
		merged = m
	}
	if m, err := configmerge.ApplyTunOwnerDNSPolicy(merged, profile); err == nil {
		merged = m
	}
	return merged
}

func (h *Handler) GetTunTopology(c *gin.Context) {
	tunSt := tunctl.Default().Status()
	bindIface := h.bindInterfaceEffective()
	tctx, err := h.buildTunTopologyContext()
	if err != nil {
		profile, _ := h.store.LoadTunProfile()
		c.JSON(http.StatusOK, TunTopology{
			TunEnabled:    tunSt.Enabled,
			TunUse:        profile.Use,
			BindInterface: bindIface,
			RoutingMode:   "inactive",
			Bypass: TunTopologyBypass{
				RocketServer: boolPtrDefault(profile.BypassRocketServer, true),
				LAN:          boolPtrDefault(profile.BypassLAN, true),
				Loopback:     boolPtrDefault(profile.BypassLoopback, true),
				CNDNSHosts:   profile.EffectiveCNResolverHosts(),
				ExtraHosts:   profile.ExtraBypassHosts,
			},
			DNS: TunTopologyDNS{
				CNResolvers:    profile.EffectiveCNResolvers(),
				RemoteResolver: profile.EffectiveRemoteResolver(),
				FakeDNSPool:    singtun.DefaultFakeDNSPool,
			},
		})
		return
	}

	topo := summarizeTunTopology(tctx, tunSt.Enabled, bindIface)
	c.JSON(http.StatusOK, topo)
}

func summarizeTunTopology(tctx tunTopologyCtx, tunEnabled bool, bindIface string) TunTopology {
	var rocketHosts []string
	includeRocket := boolPtrDefault(tctx.profile.BypassRocketServer, true)
	if includeRocket {
		if h := strings.TrimSpace(wire.HostFromURL(tctx.wireAddr)); h != "" {
			rocketHosts = []string{h}
		}
	}

	topo := TunTopology{
		TunEnabled:    tunEnabled,
		TunUse:        tctx.profile.Use,
		OwnerKey:      tctx.ownerKey,
		BindInterface: bindIface,
		TunIPv4:       tctx.tunIPv4,
		RoutingMode:   "inactive",
		Bypass: TunTopologyBypass{
			RocketServer:            includeRocket,
			RocketHosts:             rocketHosts,
			LAN:                     boolPtrDefault(tctx.profile.BypassLAN, true),
			Loopback:                boolPtrDefault(tctx.profile.BypassLoopback, true),
			CNDNSHosts:              tctx.profile.EffectiveCNResolverHosts(),
			OutboundHostsCount:      countOutboundHostLiterals(tctx.mergedJSONs),
			ExtraHosts:              tctx.profile.ExtraBypassHosts,
			TrueResolveDomainsCount: len(tctx.plan.TrueResolveDomains),
		},
		DNS: TunTopologyDNS{
			CNResolvers:    tctx.profile.EffectiveCNResolvers(),
			RemoteResolver: tctx.profile.EffectiveRemoteResolver(),
			FakeDNSPool:    singtun.DefaultFakeDNSPool,
		},
	}

	if tctx.doc == nil {
		return topo
	}

	rules := docRules(tctx.doc)
	catchAll := findTunCatchAllOutbound(rules, tctx.tunTag)
	if catchAll == "" {
		catchAll = docFirstOutboundTag(tctx.doc)
	}
	topo.CatchAllOutbound = catchAll
	if catchAll != "" && isProxyTag(catchAll, tctx.outbounds) {
		topo.RoutingMode = "whitelist"
		topo.PrimaryProxyOutbound = catchAll
	} else {
		topo.RoutingMode = "blacklist"
		topo.PrimaryProxyOutbound = findPrimaryProxyOutbound(rules, tctx.tunTag, tctx.outbounds)
	}

	topo.DNS = summarizeTunDNS(tctx.doc, rules, tctx.profile, tctx.outbounds)
	topo.RulesSummary = summarizeTunRules(rules, tctx.tunTag, tctx.outbounds)
	return topo
}

func summarizeTunDNS(doc map[string]any, rules []map[string]any, profile rvstore.TunProfile, outbounds map[string]string) TunTopologyDNS {
	out := TunTopologyDNS{
		QueryStrategy:  "UseIPv4",
		FakeDNSPool:    singtun.DefaultFakeDNSPool,
		CNResolvers:    profile.EffectiveCNResolvers(),
		RemoteResolver: profile.EffectiveRemoteResolver(),
	}
	dnsMap, _ := doc["dns"].(map[string]any)
	if dnsMap == nil {
		return out
	}
	if qs := strings.TrimSpace(anyString(dnsMap["queryStrategy"])); qs != "" {
		out.QueryStrategy = qs
	}
	if pools, ok := dnsMap["fakedns"].([]any); ok && len(pools) > 0 {
		if first, ok := pools[0].(map[string]any); ok {
			if p := strings.TrimSpace(anyString(first["ipPool"])); p != "" {
				out.FakeDNSPool = p
			}
		}
	}
	servers, _ := dnsMap["servers"].([]any)
	var cnResolvers []string
	var fakeDomains []string
	remoteAddr := ""
	remoteTag := ""
	for _, item := range servers {
		srv, ok := item.(map[string]any)
		if !ok {
			continue
		}
		addr := strings.TrimSpace(anyString(srv["address"]))
		tag := strings.TrimSpace(anyString(srv["tag"]))
		if strings.EqualFold(addr, "fakedns") {
			fakeDomains = append(fakeDomains, anyStringSlice(srv["domains"])...)
			continue
		}
		if strings.HasPrefix(tag, "tun-dns-cn") && addr != "" {
			cnResolvers = append(cnResolvers, addr)
			continue
		}
		if tag == "tun-dns-remote" && addr != "" {
			remoteAddr = addr
			remoteTag = tag
		}
	}
	if len(cnResolvers) > 0 {
		out.CNResolvers = cnResolvers
	}
	out.FakeDNSDomainsCount = len(fakeDomains)
	if len(fakeDomains) > 8 {
		out.FakeDNSSample = fakeDomains[:8]
	} else if len(fakeDomains) > 0 {
		out.FakeDNSSample = fakeDomains
	}
	if remoteAddr != "" {
		out.RemoteResolver = remoteAddr
		if !strings.Contains(strings.ToLower(remoteAddr), "+local://") && remoteTag != "" {
			for _, r := range rules {
				if !topoRuleMatchesInbound(r, remoteTag) {
					continue
				}
				target := ruleTargetTag(r)
				if isProxyTag(target, outbounds) {
					out.RemoteViaProxy = true
					break
				}
			}
		}
	}
	return out
}

func summarizeTunRules(rules []map[string]any, tunTag string, outbounds map[string]string) TunTopologyRuleSummary {
	var sum TunTopologyRuleSummary
	usedSet := make(map[string]struct{})
	for _, r := range rules {
		if !topoRuleMatchesInbound(r, tunTag) {
			continue
		}
		target := ruleTargetTag(r)
		if target != "" && target != "dns-out" {
			usedSet[target] = struct{}{}
		}
		if strings.EqualFold(anyString(r["network"]), "udp") &&
			portSpecMatches(anyString(r["port"]), 443) &&
			(target == "blackhole" || strings.EqualFold(outbounds[target], "blackhole")) {
			sum.BlockQUIC = true
		}
		if isProxyTag(target, outbounds) {
			sum.ProxyRuleCount++
			sum.ProxyDomainTokens += len(ruleDomains(r))
		} else if target == "direct" || strings.EqualFold(outbounds[target], "freedom") {
			sum.DirectRuleCount++
		}
	}
	if len(usedSet) > 0 {
		sum.OutboundsUsed = make([]string, 0, len(usedSet))
		for k := range usedSet {
			sum.OutboundsUsed = append(sum.OutboundsUsed, k)
		}
		sort.Strings(sum.OutboundsUsed)
	}
	return sum
}

func parseRouteCheckTarget(rawTarget, rawNet string, rawPort int) (host string, port int, network string, isIP bool, err error) {
	input := strings.TrimSpace(rawTarget)
	if input == "" {
		return "", 0, "", false, errors.New("请输入域名、IP 或 URL")
	}
	network = strings.ToLower(strings.TrimSpace(rawNet))
	if network == "" {
		network = "tcp"
	}
	if network != "tcp" && network != "udp" {
		return "", 0, "", false, errors.New("network 仅支持 tcp 或 udp")
	}
	if rawPort < 0 || rawPort > 65535 {
		return "", 0, "", false, errors.New("port 必须在 1-65535 之间")
	}
	port = rawPort

	if strings.Contains(input, "://") {
		u, parseErr := url.Parse(input)
		if parseErr != nil || strings.TrimSpace(u.Hostname()) == "" {
			return "", 0, "", false, errors.New("无法解析 URL 目标")
		}
		host = strings.TrimSpace(u.Hostname())
		if port == 0 {
			if ps := u.Port(); ps != "" {
				p, pErr := strconv.Atoi(ps)
				if pErr != nil || p < 1 || p > 65535 {
					return "", 0, "", false, errors.New("URL 端口无效")
				}
				port = p
			} else {
				switch strings.ToLower(u.Scheme) {
				case "http", "ws":
					port = 80
				default:
					port = 443
				}
			}
		}
	} else if addr, addrErr := netip.ParseAddr(input); addrErr == nil {
		host = addr.String()
		isIP = true
	} else if h, ps, splitErr := net.SplitHostPort(input); splitErr == nil {
		h = strings.TrimSpace(h)
		if h == "" {
			return "", 0, "", false, errors.New("主机名不能为空")
		}
		p, pErr := strconv.Atoi(ps)
		if pErr != nil || p < 1 || p > 65535 {
			return "", 0, "", false, errors.New("端口无效")
		}
		host = h
		if port == 0 {
			port = p
		}
	} else {
		if strings.ContainsAny(input, " \t\r\n/\\?#") {
			return "", 0, "", false, errors.New("目标格式无效，请输入域名、IP、host:port 或完整 URL")
		}
		host = strings.TrimSuffix(input, ".")
		if host == "" {
			return "", 0, "", false, errors.New("目标主机名不能为空")
		}
	}

	if addr, addrErr := netip.ParseAddr(host); addrErr == nil {
		host = addr.String()
		isIP = true
	}
	if port == 0 {
		port = 443
	}
	return host, port, network, isIP, nil
}

func isTrueResolveDomain(host string, domains []string) bool {
	lower := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	if lower == "" {
		return false
	}
	for _, d := range domains {
		d = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(d), "."))
		if d != "" && (lower == d || strings.HasSuffix(lower, "."+d)) {
			return true
		}
	}
	return false
}

func matchBypassIP(addr netip.Addr, plan tunctl.BypassPlan, profile rvstore.TunProfile) (bool, string) {
	if singtun.IsFakeDNSAddr(addr) {
		return false, ""
	}
	if addr.IsLoopback() && boolPtrDefault(profile.BypassLoopback, true) {
		return true, "回环地址"
	}
	for _, cn := range profile.EffectiveCNResolverHosts() {
		if cnAddr, err := netip.ParseAddr(cn); err == nil && cnAddr == addr {
			return true, "国内 DNS"
		}
	}
	for _, p := range plan.RouteExcludes {
		if isFakeDNSPrefix(p) {
			continue
		}
		if p.Contains(addr) {
			if p.Addr().IsLoopback() {
				return true, "回环地址"
			}
			if p.Addr().IsPrivate() || p.Addr().IsLinkLocalUnicast() {
				return true, "局域网网段"
			}
			return true, "绕行网段 " + p.String()
		}
	}
	return false, ""
}

func isFakeDNSPrefix(p netip.Prefix) bool {
	s := p.String()
	return s == "198.18.0.0/15" || s == "198.18.0.0/16"
}

func matchBypassDomain(host string, plan tunctl.BypassPlan) (bool, string) {
	lower := strings.ToLower(strings.TrimSuffix(host, "."))
	for _, h := range plan.Hosts {
		h = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(h), "."))
		if h == "" {
			continue
		}
		if _, err := netip.ParseAddr(h); err == nil {
			continue
		}
		if lower == h || strings.HasSuffix(lower, "."+h) {
			return true, "控制面 / 节点 / 绕行域名 " + h
		}
	}
	return false, ""
}

func classifyDomainDNSTier(host string, doc map[string]any, outboundKind, source string) (tier, detail string) {
	if doc == nil {
		return "none", ""
	}
	dnsMap, _ := doc["dns"].(map[string]any)
	if dnsMap == nil {
		return "none", ""
	}
	servers, _ := dnsMap["servers"].([]any)
	hasRemote := false
	fakeHasGeosite := false
	for _, item := range servers {
		srv, ok := item.(map[string]any)
		if !ok {
			continue
		}
		addr := strings.TrimSpace(anyString(srv["address"]))
		tag := strings.TrimSpace(anyString(srv["tag"]))
		domains := anyStringSlice(srv["domains"])
		if strings.EqualFold(addr, "fakedns") {
			for _, tok := range domains {
				if strings.HasPrefix(strings.ToLower(strings.TrimSpace(tok)), "geosite:") {
					fakeHasGeosite = true
					break
				}
			}
			if matchAnyDomainToken(host, domains) {
				return "fakedns", "命中 FakeDNS 域名列表"
			}
			continue
		}
		if strings.HasPrefix(tag, "tun-dns-cn") {
			if matchAnyDomainToken(host, domains) {
				return "cn_dns", "命中直连/国内 DNS 域名列表"
			}
			continue
		}
		if tag == "tun-dns-remote" {
			hasRemote = true
			if len(domains) > 0 && matchAnyDomainToken(host, domains) {
				return "remote_dns", "命中境外 DNS 域名列表"
			}
		}
	}
	if source == "live_router" {
		if outboundKind == "proxy" {
			if hasRemote {
				if fakeHasGeosite {
					return "fakedns", "命中代理域名集 → FakeDNS 虚拟池（未命中则经代理走境外 DNS）"
				}
				return "remote_dns", "非国内域名：匹配 FakeDNS 或经代理走境外 DNS"
			}
			return "fakedns", "命中代理域名集 → FakeDNS 虚拟池"
		}
		if outboundKind == "direct" {
			return "cn_dns", "国内真实 DNS 解析"
		}
	}
	if hasRemote {
		return "remote_dns", "未命中明确域名列表，将由境外 DNS 兜底解析"
	}
	return "cn_dns", "未命中明确 FakeDNS 规则，默认交由国内 DNS 解析（geosite 需运行态验证）"
}

func matchAnyDomainToken(host string, tokens []string) bool {
	lower := strings.ToLower(strings.TrimSuffix(host, "."))
	for _, tok := range tokens {
		tok = strings.ToLower(strings.TrimSpace(tok))
		if tok == "" || strings.HasPrefix(tok, "geosite:") || strings.HasPrefix(tok, "regexp:") {
			continue
		}
		switch {
		case strings.HasPrefix(tok, "full:"):
			if lower == strings.TrimSuffix(strings.TrimPrefix(tok, "full:"), ".") {
				return true
			}
		case strings.HasPrefix(tok, "domain:"):
			d := strings.TrimSuffix(strings.TrimPrefix(tok, "domain:"), ".")
			if d != "" && (lower == d || strings.HasSuffix(lower, "."+d)) {
				return true
			}
		case strings.HasPrefix(tok, "keyword:"):
			kw := strings.TrimPrefix(tok, "keyword:")
			if kw != "" && strings.Contains(lower, kw) {
				return true
			}
		default:
			d := strings.TrimSuffix(tok, ".")
			if d != "" && (lower == d || strings.HasSuffix(lower, "."+d)) {
				return true
			}
		}
	}
	return false
}

func matchAnyIPToken(addr netip.Addr, tokens []string) bool {
	if !addr.IsValid() {
		return false
	}
	for _, tok := range tokens {
		tok = strings.TrimSpace(tok)
		if tok == "" || strings.HasPrefix(strings.ToLower(tok), "geoip:") {
			continue
		}
		if p, err := netip.ParsePrefix(tok); err == nil {
			if p.Contains(addr) {
				return true
			}
			continue
		}
		if a, err := netip.ParseAddr(tok); err == nil && a == addr {
			return true
		}
	}
	return false
}

func classifyOutboundKind(tag string, outbounds map[string]string) string {
	tag = strings.TrimSpace(tag)
	if tag == "" {
		return "direct"
	}
	proto := strings.ToLower(outbounds[tag])
	switch {
	case tag == "dns-out" || proto == "dns":
		return "dns"
	case tag == "blackhole" || tag == "block" || proto == "blackhole":
		return "block"
	case tag == "direct" || proto == "freedom":
		return "direct"
	default:
		return "proxy"
	}
}

func isProxyTag(tag string, outbounds map[string]string) bool {
	tag = strings.TrimSpace(tag)
	if tag == "" {
		return false
	}
	switch strings.ToLower(tag) {
	case "direct", "freedom", "blackhole", "block", "dns-out":
		return false
	}
	proto, exists := outbounds[tag]
	if !exists {
		return true
	}
	switch strings.ToLower(proto) {
	case "", "freedom", "direct", "blackhole", "block", "dns", "tun":
		return false
	default:
		return true
	}
}

func findTunCatchAllOutbound(rules []map[string]any, tunTag string) string {
	for _, r := range rules {
		if !topoRuleMatchesInbound(r, tunTag) {
			continue
		}
		if len(ruleDomains(r)) > 0 || len(anyStringSlice(r["ip"])) > 0 ||
			len(anyStringSlice(r["protocol"])) > 0 || len(anyStringSlice(r["source"])) > 0 ||
			len(anyStringSlice(r["user"])) > 0 || r["attrs"] != nil {
			continue
		}
		if strings.TrimSpace(anyString(r["port"])) != "" ||
			strings.TrimSpace(anyString(r["sourcePort"])) != "" ||
			strings.TrimSpace(anyString(r["network"])) != "" {
			continue
		}
		if tag := ruleTargetTag(r); tag != "" {
			return tag
		}
	}
	return ""
}

func findPrimaryProxyOutbound(rules []map[string]any, tunTag string, outbounds map[string]string) string {
	for _, r := range rules {
		if !topoRuleMatchesInbound(r, tunTag) {
			continue
		}
		tag := ruleTargetTag(r)
		if !isProxyTag(tag, outbounds) {
			continue
		}
		for _, d := range ruleDomains(r) {
			if d == "geosite:gfw" || d == "geosite:google" || d == "geosite:youtube" {
				return tag
			}
		}
	}
	for _, r := range rules {
		if !topoRuleMatchesInbound(r, tunTag) {
			continue
		}
		if tag := ruleTargetTag(r); isProxyTag(tag, outbounds) {
			return tag
		}
	}
	var tags []string
	for tag := range outbounds {
		if isProxyTag(tag, outbounds) {
			tags = append(tags, tag)
		}
	}
	sort.Strings(tags)
	if len(tags) > 0 {
		return tags[0]
	}
	return ""
}

func countOutboundHostLiterals(rawJSONs []string) int {
	seen := make(map[string]struct{})
	for _, raw := range rawJSONs {
		var doc struct {
			Outbounds []struct {
				Protocol string          `json:"protocol"`
				Settings json.RawMessage `json:"settings"`
			} `json:"outbounds"`
		}
		if json.Unmarshal([]byte(raw), &doc) != nil {
			continue
		}
		for _, ob := range doc.Outbounds {
			proto := strings.ToLower(strings.TrimSpace(ob.Protocol))
			switch proto {
			case "freedom", "blackhole", "dns", "loopback":
				continue
			}
			var s struct {
				Address string `json:"address"`
				Servers []struct {
					Address string `json:"address"`
				} `json:"servers"`
				Vnext []struct {
					Address string `json:"address"`
				} `json:"vnext"`
				Peers []struct {
					Endpoint string `json:"endpoint"`
				} `json:"peers"`
			}
			if json.Unmarshal(ob.Settings, &s) != nil {
				continue
			}
			if a := strings.TrimSpace(s.Address); a != "" {
				seen[a] = struct{}{}
			}
			for _, x := range s.Servers {
				if a := strings.TrimSpace(x.Address); a != "" {
					seen[a] = struct{}{}
				}
			}
			for _, x := range s.Vnext {
				if a := strings.TrimSpace(x.Address); a != "" {
					seen[a] = struct{}{}
				}
			}
			for _, x := range s.Peers {
				if a := strings.TrimSpace(x.Endpoint); a != "" {
					seen[a] = struct{}{}
				}
			}
		}
	}
	return len(seen)
}

func docTunTag(doc map[string]any) string {
	if services, ok := doc["services"].(map[string]any); ok {
		if tun, ok := services["tun"].(map[string]any); ok {
			if tag := strings.TrimSpace(anyString(tun["tag"])); tag != "" {
				return tag
			}
		}
	}
	return "tun-in"
}

func docTunIPv4(doc map[string]any) string {
	services, _ := doc["services"].(map[string]any)
	tun, _ := services["tun"].(map[string]any)
	ips, _ := tun["ips"].([]any)
	for _, item := range ips {
		entry, ok := item.(map[string]any)
		if !ok {
			continue
		}
		octs, ok := entry["ip"].([]any)
		if !ok || len(octs) < 4 {
			continue
		}
		parts := make([]string, 4)
		valid := true
		for i := 0; i < 4; i++ {
			f, ok := octs[i].(float64)
			if !ok {
				valid = false
				break
			}
			parts[i] = strconv.Itoa(int(f))
		}
		if valid {
			prefix := singtun.DefaultTunPrefix
			if p, ok := entry["prefix"].(float64); ok && int(p) > 0 && int(p) <= 32 {
				prefix = int(p)
			}
			return fmt.Sprintf("%s/%d", strings.Join(parts, "."), prefix)
		}
	}
	return fmt.Sprintf("%s/%d", singtun.DefaultTunIPv4, singtun.DefaultTunPrefix)
}

func docOutboundProtocols(doc map[string]any) map[string]string {
	res := make(map[string]string)
	rawObs, _ := doc["outbounds"].([]any)
	for _, item := range rawObs {
		ob, ok := item.(map[string]any)
		if !ok {
			continue
		}
		if tag := strings.TrimSpace(anyString(ob["tag"])); tag != "" {
			res[tag] = strings.ToLower(strings.TrimSpace(anyString(ob["protocol"])))
		}
	}
	return res
}

func docFirstOutboundTag(doc map[string]any) string {
	rawObs, _ := doc["outbounds"].([]any)
	for _, item := range rawObs {
		ob, ok := item.(map[string]any)
		if !ok {
			continue
		}
		if tag := strings.TrimSpace(anyString(ob["tag"])); tag != "" {
			return tag
		}
	}
	return ""
}

func docRules(doc map[string]any) []map[string]any {
	routing, _ := doc["routing"].(map[string]any)
	if routing == nil {
		return nil
	}
	rawRules, _ := routing["rules"].([]any)
	out := make([]map[string]any, 0, len(rawRules))
	for _, item := range rawRules {
		if r, ok := item.(map[string]any); ok {
			out = append(out, r)
		}
	}
	return out
}

func ruleTargetTag(r map[string]any) string {
	if tag := strings.TrimSpace(anyString(r["outboundTag"])); tag != "" {
		return tag
	}
	return strings.TrimSpace(anyString(r["balancerTag"]))
}

func ruleDomains(r map[string]any) []string {
	out := anyStringSlice(r["domain"])
	out = append(out, anyStringSlice(r["domains"])...)
	return out
}

func topoRuleMatchesInbound(r map[string]any, targetTag string) bool {
	raw, ok := r["inboundTag"]
	if !ok || raw == nil {
		return true
	}
	tags := anyStringSlice(raw)
	if len(tags) == 0 {
		return true
	}
	for _, item := range tags {
		for _, part := range strings.Split(item, ",") {
			if strings.TrimSpace(part) == targetTag {
				return true
			}
		}
	}
	return false
}

func portSpecMatches(spec string, port int) bool {
	for _, part := range strings.Split(spec, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		if p, err := strconv.Atoi(part); err == nil {
			if p == port {
				return true
			}
			continue
		}
		if a, b, ok := strings.Cut(part, "-"); ok {
			lo, err1 := strconv.Atoi(strings.TrimSpace(a))
			hi, err2 := strconv.Atoi(strings.TrimSpace(b))
			if err1 == nil && err2 == nil && lo <= port && port <= hi {
				return true
			}
		}
	}
	return false
}

func boolPtrDefault(v *bool, def bool) bool {
	if v == nil {
		return def
	}
	return *v
}

func anyString(v any) string {
	switch x := v.(type) {
	case string:
		return x
	case float64:
		return strconv.Itoa(int(x))
	case int:
		return strconv.Itoa(x)
	default:
		return ""
	}
}

func anyStringSlice(v any) []string {
	switch x := v.(type) {
	case string:
		if s := strings.TrimSpace(x); s != "" {
			return []string{s}
		}
	case []string:
		out := make([]string, 0, len(x))
		for _, s := range x {
			if s = strings.TrimSpace(s); s != "" {
				out = append(out, s)
			}
		}
		return out
	case []any:
		out := make([]string, 0, len(x))
		for _, item := range x {
			if s := strings.TrimSpace(anyString(item)); s != "" {
				out = append(out, s)
			}
		}
		return out
	}
	return nil
}
