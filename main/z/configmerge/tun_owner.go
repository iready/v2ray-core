package configmerge

import (
	"encoding/json"
	"net"
	"strconv"
	"strings"
)

// ApplyTunOwnerPolicy 为 TUN 拥有者补齐 sniff、IP 兜底路由与 blackhole 出站。
func ApplyTunOwnerPolicy(raw string) (string, error) {
	if raw == "" {
		return raw, nil
	}
	var doc map[string]interface{}
	if err := json.Unmarshal([]byte(raw), &doc); err != nil {
		return raw, err
	}
	services, _ := doc["services"].(map[string]interface{})
	tun, _ := services["tun"].(map[string]interface{})
	if tun == nil {
		return raw, nil
	}
	tunTag := tunInboundTag(tun)
	ensureDefaultTunSniffing(tun)
	ensureTunBlockQUICRule(doc, tunTag)
	directTag := ensureDirectFreedomOutbound(doc)
	ensureFreedomUseIPv4(doc)
	ensureTunFakeDNSProxyRule(doc, tunTag)
	ensureTunFinalDirectRule(doc, tunTag, directTag)
	ensureBlackholeOutbound(doc)
	ensureOverrideAccessLogDest(doc)
	return marshalDoc(doc)
}

func tunInboundTag(tun map[string]interface{}) string {
	if tag, ok := tun["tag"].(string); ok && strings.TrimSpace(tag) != "" {
		return strings.TrimSpace(tag)
	}
	return "tun-in"
}

func ensureFakeDNSOverride(v interface{}) []interface{} {
	out := []interface{}{}
	seen := map[string]struct{}{}
	has := false
	add := func(s string) {
		s = strings.TrimSpace(s)
		if s == "" {
			return
		}
		lower := strings.ToLower(s)
		if _, dup := seen[lower]; dup {
			return
		}
		seen[lower] = struct{}{}
		if lower == "fakedns" {
			has = true
		}
		out = append(out, s)
	}
	switch t := v.(type) {
	case []interface{}:
		for _, x := range t {
			add(asString(x))
		}
	case []string:
		for _, s := range t {
			add(s)
		}
	}
	if !has {
		out = append([]interface{}{"fakedns"}, out...)
	}
	return out
}

func ensureDirectFreedomOutbound(doc map[string]interface{}) string {
	if tag := firstDirectOutboundTag(doc); tag != "" && hasOutboundTag(doc, tag) {
		return tag
	}
	const tag = "direct"
	if !hasOutboundTag(doc, tag) {
		obRaw, _ := doc["outbounds"].([]interface{})
		obRaw = append(obRaw, map[string]interface{}{
			"protocol": "freedom",
			"tag":      tag,
			"settings": map[string]interface{}{},
		})
		doc["outbounds"] = obRaw
	}
	return tag
}

func hasOutboundTag(doc map[string]interface{}, tag string) bool {
	obRaw, ok := doc["outbounds"].([]interface{})
	if !ok {
		return false
	}
	for _, item := range obRaw {
		ob, ok := item.(map[string]interface{})
		if !ok {
			continue
		}
		if asString(ob["tag"]) == tag {
			return true
		}
	}
	return false
}

func ensureTunFinalDirectRule(doc map[string]interface{}, tunTag, directTag string) {
	routing, _ := doc["routing"].(map[string]interface{})
	if routing == nil {
		routing = map[string]interface{}{}
		doc["routing"] = routing
	}
	rules, _ := routing["rules"].([]interface{})
	if hasTunCatchAllDirect(rules, tunTag, directTag) || indexTunCatchAll(rules, tunTag) >= 0 {
		return
	}
	rules = append(rules, map[string]interface{}{
		"type":        "field",
		"inboundTag":  []interface{}{tunTag},
		"outboundTag": directTag,
	})
	routing["rules"] = rules
}

const tunFakeDNSPool = "198.18.0.0/15"

// ensureTunFakeDNSProxyRule FakeDNS 段单独进代理。不能塞进带 domain 的 geoip:!cn 规则：
// 嗅探未改写时只有 198.18.x，AND 域名条件会失败，流量落到 catch-all direct 黑洞，UI 卡死。
func ensureTunFakeDNSProxyRule(doc map[string]interface{}, tunTag string) {
	proxyTag := preferTUNProxyOutboundTag(doc)
	if proxyTag == "" {
		return
	}
	routing, _ := doc["routing"].(map[string]interface{})
	if routing == nil {
		routing = map[string]interface{}{}
		doc["routing"] = routing
	}
	rules, _ := routing["rules"].([]interface{})
	if hasTunFakeDNSProxyRule(rules, tunTag, proxyTag) {
		return
	}
	insert := map[string]interface{}{
		"type":        "field",
		"inboundTag":  []interface{}{tunTag},
		"ip":          []interface{}{tunFakeDNSPool},
		"outboundTag": proxyTag,
	}
	routing["rules"] = insertRuleBeforeTunCatchAll(rules, tunTag, insert)
}

func hasTunFakeDNSProxyRule(rules []interface{}, tunTag, proxyTag string) bool {
	for _, item := range rules {
		rule, ok := item.(map[string]interface{})
		if !ok {
			continue
		}
		if !ruleMatchesInbound(rule, tunTag) {
			continue
		}
		if asString(rule["outboundTag"]) != proxyTag {
			continue
		}
		if ruleHasDomainConstraint(rule) {
			continue
		}
		if portAsString(rule["port"]) != "" || asString(rule["network"]) != "" {
			continue
		}
		if ruleHasIP(rule, tunFakeDNSPool) && ruleIPCount(rule) == 1 {
			return true
		}
	}
	return false
}

func ruleIPCount(rule map[string]interface{}) int {
	switch v := rule["ip"].(type) {
	case string:
		if v == "" {
			return 0
		}
		return 1
	case []interface{}:
		return len(v)
	default:
		return 0
	}
}

func insertRuleBeforeTunCatchAll(rules []interface{}, tunTag string, insert map[string]interface{}) []interface{} {
	if i := indexTunCatchAll(rules, tunTag); i >= 0 {
		return append(rules[:i], append([]interface{}{insert}, rules[i:]...)...)
	}
	return append(rules, insert)
}

func indexTunCatchAll(rules []interface{}, tunTag string) int {
	for i, item := range rules {
		rule, ok := item.(map[string]interface{})
		if !ok {
			continue
		}
		if !ruleMatchesInbound(rule, tunTag) {
			continue
		}
		if ruleHasDomainConstraint(rule) || ruleHasIPConstraint(rule) ||
			hasRuleListOrMapValue(rule["protocol"]) || hasRuleListOrMapValue(rule["source"]) ||
			hasRuleListOrMapValue(rule["user"]) || hasRuleListOrMapValue(rule["attrs"]) {
			continue
		}
		if portAsString(rule["port"]) != "" || portAsString(rule["sourcePort"]) != "" || asString(rule["network"]) != "" {
			continue
		}
		return i
	}
	return -1
}

func tunCatchAllProxyTag(doc map[string]interface{}, tunTag string) string {
	routing, _ := doc["routing"].(map[string]interface{})
	if routing == nil {
		return ""
	}
	rules, _ := routing["rules"].([]interface{})
	idx := indexTunCatchAll(rules, tunTag)
	if idx < 0 {
		return ""
	}
	rule, ok := rules[idx].(map[string]interface{})
	if !ok {
		return ""
	}
	outTag := strings.TrimSpace(asString(rule["outboundTag"]))
	if isProxyOutboundTag(doc, outTag) {
		return outTag
	}
	return ""
}

func ruleHasIP(rule map[string]interface{}, want string) bool {
	raw, ok := rule["ip"]
	if !ok {
		return false
	}
	switch v := raw.(type) {
	case string:
		return v == want
	case []interface{}:
		for _, x := range v {
			if asString(x) == want {
				return true
			}
		}
	}
	return false
}

func hasTunCatchAllDirect(rules []interface{}, tunTag, directTag string) bool {
	for _, item := range rules {
		rule, ok := item.(map[string]interface{})
		if !ok {
			continue
		}
		if !ruleMatchesInbound(rule, tunTag) {
			continue
		}
		if asString(rule["outboundTag"]) != directTag {
			continue
		}
		if ruleHasDomainConstraint(rule) || ruleHasIPConstraint(rule) {
			continue
		}
		if portAsString(rule["port"]) != "" || portAsString(rule["sourcePort"]) != "" || asString(rule["network"]) != "" {
			continue
		}
		return true
	}
	return false
}

func ensureDefaultTunSniffing(tun map[string]interface{}) {
	normalizeTunSniffingSettings(tun)
	if sniff, ok := tun["sniffingSettings"].(map[string]interface{}); ok && sniff != nil {
		// 强制开启协议嗅探并允许载荷（TLS SNI / HTTP Host）改写，避免非 FakeDNS 流量跳过内容嗅探。
		sniff["enabled"] = true
		sniff["metadataOnly"] = false
		delete(sniff, "metadata_only")
		override := ensureFakeDNSOverride(sniff["destinationOverride"])
		if sniff["destinationOverride"] == nil || len(override) <= 1 && isEmptyOverrideInput(sniff["destinationOverride"]) {
			sniff["destinationOverride"] = []interface{}{"fakedns", "http", "tls", "quic"}
		} else {
			sniff["destinationOverride"] = override
		}
		delete(sniff, "destination_override")
		delete(sniff, "destOverride")
		return
	}
	tun["sniffingSettings"] = map[string]interface{}{
		"enabled":             true,
		"metadataOnly":        false,
		"destinationOverride": []interface{}{"fakedns", "http", "tls", "quic"},
	}
}

func isEmptyOverrideInput(v interface{}) bool {
	switch t := v.(type) {
	case nil:
		return true
	case []interface{}:
		return len(t) == 0
	case []string:
		return len(t) == 0
	default:
		return false
	}
}

// TunRoutesForeignIPToProxy 判断 TUN 是否配置了会让海外裸 IP（如 1.1.1.1:443）走代理的规则。
func TunRoutesForeignIPToProxy(raw string) bool {
	if strings.TrimSpace(raw) == "" {
		return false
	}
	var doc map[string]interface{}
	if err := json.Unmarshal([]byte(raw), &doc); err != nil {
		return false
	}
	services, _ := doc["services"].(map[string]interface{})
	tun, _ := services["tun"].(map[string]interface{})
	if tun == nil {
		return false
	}
	tunTag := tunInboundTag(tun)
	routing, _ := doc["routing"].(map[string]interface{})
	if routing == nil {
		return false
	}
	rules, _ := routing["rules"].([]interface{})
	for _, item := range rules {
		rule, ok := item.(map[string]interface{})
		if !ok || !ruleMatchesInbound(rule, tunTag) {
			continue
		}
		outboundTag := strings.TrimSpace(asString(rule["outboundTag"]))
		balancerTag := strings.TrimSpace(asString(rule["balancerTag"]))
		isProxy := balancerTag != "" || isProxyOutboundTag(doc, outboundTag)

		hasDomain := ruleHasDomainConstraint(rule)
		hasIP := ruleHasIPConstraint(rule)
		netStr := strings.ToLower(strings.TrimSpace(asString(rule["network"])))
		portStr := strings.TrimSpace(portAsString(rule["port"]))

		if !hasDomain && !hasIP && netStr == "" && portStr == "" {
			return isProxy
		}
		if hasDomain {
			continue
		}
		if netStr != "" && !strings.Contains(netStr, "tcp") {
			continue
		}
		if portStr != "" && !portSpecMatches443(portStr) {
			continue
		}
		if !isProxy {
			continue
		}
		if !hasIP || ruleHasIPFold(rule, "geoip:!cn") || ruleHasIPFold(rule, "1.1.1.1") || ruleHasIPFold(rule, "1.1.1.1/32") {
			return true
		}
	}
	return false
}

func ruleHasDomainConstraint(rule map[string]interface{}) bool {
	for _, key := range []string{"domain", "domains"} {
		raw, ok := rule[key]
		if !ok || raw == nil {
			continue
		}
		switch v := raw.(type) {
		case string:
			if strings.TrimSpace(v) != "" {
				return true
			}
		case []interface{}:
			if len(v) > 0 {
				return true
			}
		case []string:
			if len(v) > 0 {
				return true
			}
		default:
			return true
		}
	}
	return false
}

func ruleHasIPFold(rule map[string]interface{}, want string) bool {
	raw, ok := rule["ip"]
	if !ok || raw == nil {
		return false
	}
	switch v := raw.(type) {
	case string:
		return strings.EqualFold(strings.TrimSpace(v), want)
	case []interface{}:
		for _, x := range v {
			if strings.EqualFold(strings.TrimSpace(asString(x)), want) {
				return true
			}
		}
	case []string:
		for _, s := range v {
			if strings.EqualFold(strings.TrimSpace(s), want) {
				return true
			}
		}
	}
	return false
}

func portSpecMatches443(spec string) bool {
	for _, part := range strings.Split(spec, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		if p, err := strconv.Atoi(part); err == nil {
			if p == 443 {
				return true
			}
			continue
		}
		if a, b, ok := strings.Cut(part, "-"); ok {
			lo, err1 := strconv.Atoi(strings.TrimSpace(a))
			hi, err2 := strconv.Atoi(strings.TrimSpace(b))
			if err1 == nil && err2 == nil && lo <= 443 && 443 <= hi {
				return true
			}
		}
	}
	return false
}

func firstDirectOutboundTag(doc map[string]interface{}) string {
	obRaw, ok := doc["outbounds"].([]interface{})
	if !ok {
		return "direct"
	}
	for _, item := range obRaw {
		ob, ok := item.(map[string]interface{})
		if !ok {
			continue
		}
		protocol := strings.ToLower(strings.TrimSpace(asString(ob["protocol"])))
		if protocol != "freedom" && protocol != "direct" {
			continue
		}
		if tag := strings.TrimSpace(asString(ob["tag"])); tag != "" {
			return tag
		}
	}
	return "direct"
}

// ensureTunBlockQUICRule 国内 QUIC 直连；其余 UDP/443 仍丢弃，迫使浏览器回退 TCP。
func ensureTunBlockQUICRule(doc map[string]interface{}, tunTag string) {
	routing, _ := doc["routing"].(map[string]interface{})
	if routing == nil {
		routing = map[string]interface{}{}
		doc["routing"] = routing
	}
	rules, _ := routing["rules"].([]interface{})
	directTag := firstDirectOutboundTag(doc)
	if !hasTunCNQUICDirectRule(rules, tunTag, directTag) {
		rules = append([]interface{}{map[string]interface{}{
			"type":        "field",
			"inboundTag":  []interface{}{tunTag},
			"network":     "udp",
			"port":        "443",
			"ip":          []interface{}{"geoip:cn"},
			"outboundTag": directTag,
		}}, rules...)
	}
	if !hasTunQUICBlockRule(rules, tunTag) {
		block := map[string]interface{}{
			"type":        "field",
			"inboundTag":  []interface{}{tunTag},
			"network":     "udp",
			"port":        "443",
			"outboundTag": "blackhole",
		}
		at := indexTunCNQUICDirect(rules, tunTag, directTag) + 1
		if at <= 0 {
			at = 0
		}
		rules = append(rules[:at], append([]interface{}{block}, rules[at:]...)...)
	}
	routing["rules"] = rules
	ensureBlackholeOutbound(doc)
}

func hasTunCNQUICDirectRule(rules []interface{}, tunTag, directTag string) bool {
	return indexTunCNQUICDirect(rules, tunTag, directTag) >= 0
}

func indexTunCNQUICDirect(rules []interface{}, tunTag, directTag string) int {
	for i, item := range rules {
		rule, ok := item.(map[string]interface{})
		if !ok || !isTunQUICRule(rule, tunTag) {
			continue
		}
		if asString(rule["outboundTag"]) == directTag && ruleHasIP(rule, "geoip:cn") {
			return i
		}
	}
	return -1
}

func isTunQUICRule(rule map[string]interface{}, tunTag string) bool {
	if !ruleMatchesInbound(rule, tunTag) {
		return false
	}
	if !strings.EqualFold(asString(rule["network"]), "udp") {
		return false
	}
	return portAsString(rule["port"]) == "443"
}

func hasTunQUICBlockRule(rules []interface{}, tunTag string) bool {
	for _, item := range rules {
		rule, ok := item.(map[string]interface{})
		if !ok || !isTunQUICRule(rule, tunTag) {
			continue
		}
		if asString(rule["outboundTag"]) == "blackhole" {
			return true
		}
	}
	return false
}

func ruleMatchesInbound(rule map[string]interface{}, tunTag string) bool {
	raw, ok := rule["inboundTag"]
	if !ok {
		return true
	}
	switch tags := raw.(type) {
	case string:
		trimmed := strings.TrimSpace(tags)
		if trimmed == "" {
			return true
		}
		for _, part := range strings.Split(trimmed, ",") {
			if strings.TrimSpace(part) == tunTag {
				return true
			}
		}
		return false
	case []interface{}:
		if len(tags) == 0 {
			return true
		}
		for _, t := range tags {
			for _, part := range strings.Split(asString(t), ",") {
				if strings.TrimSpace(part) == tunTag {
					return true
				}
			}
		}
	}
	return false
}

// tunProxyRuleDomains 收集命中 tunTag 且指向代理出站的规则域名（原样保留前缀供 FakeDNS 共用）。
func tunProxyRuleDomains(doc map[string]interface{}, tunTag string) []string {
	routing, _ := doc["routing"].(map[string]interface{})
	if routing == nil {
		return nil
	}
	rules, _ := routing["rules"].([]interface{})
	if len(rules) == 0 {
		return nil
	}
	seen := make(map[string]struct{})
	var out []string
	for _, item := range rules {
		rule, ok := item.(map[string]interface{})
		if !ok || !ruleMatchesInbound(rule, tunTag) {
			continue
		}
		if !isProxyOutboundTag(doc, asString(rule["outboundTag"])) {
			continue
		}
		for _, key := range []string{"domain", "domains"} {
			raw, ok := rule[key]
			if !ok {
				continue
			}
			for _, tok := range ruleDomainTokens(raw) {
				tok = strings.TrimSpace(tok)
				if tok == "" || net.ParseIP(tok) != nil {
					continue
				}
				if _, dup := seen[tok]; dup {
					continue
				}
				seen[tok] = struct{}{}
				out = append(out, tok)
			}
		}
	}
	return out
}

func isProxyOutboundTag(doc map[string]interface{}, tag string) bool {
	tag = strings.TrimSpace(tag)
	if tag == "" {
		return false
	}
	switch strings.ToLower(tag) {
	case "direct", "freedom", "blackhole", "block", "dns-out":
		return false
	}
	obRaw, ok := doc["outbounds"].([]interface{})
	if !ok {
		return true
	}
	for _, item := range obRaw {
		ob, ok := item.(map[string]interface{})
		if !ok {
			continue
		}
		if strings.TrimSpace(asString(ob["tag"])) != tag {
			continue
		}
		protocol := strings.ToLower(strings.TrimSpace(asString(ob["protocol"])))
		switch protocol {
		case "", "freedom", "direct", "blackhole", "block", "dns", "tun":
			return false
		}
		return true
	}
	return true
}

func ruleHasIPConstraint(rule map[string]interface{}) bool {
	raw, ok := rule["ip"]
	if !ok || raw == nil {
		return false
	}
	switch v := raw.(type) {
	case string:
		return strings.TrimSpace(v) != ""
	case []interface{}:
		return len(v) > 0
	case []string:
		return len(v) > 0
	}
	return true
}

// tunDirectRuleDomains 收集命中 tunTag、无 ip 约束且指向直连 freedom 的规则域名。
// 普通域名与 full:/domain: 归一成主机名；geosite: 原样保留；regex/keyword/IP 跳过。
func tunDirectRuleDomains(doc map[string]interface{}, tunTag string) []string {
	routing, _ := doc["routing"].(map[string]interface{})
	if routing == nil {
		return nil
	}
	rules, _ := routing["rules"].([]interface{})
	if len(rules) == 0 {
		return nil
	}
	// 按 outbounds 的 protocol 判定直连，而不是靠 tag 名字：
	// 用户完全可以把 freedom 出站命名为任意 tag（如 my_direct）。
	directTags := directOutboundTags(doc)
	if len(directTags) == 0 {
		return nil
	}
	seen := make(map[string]struct{})
	var out []string
	for _, item := range rules {
		rule, ok := item.(map[string]interface{})
		if !ok || !ruleMatchesInbound(rule, tunTag) || ruleHasIPConstraint(rule) {
			continue
		}
		if _, ok := directTags[asString(rule["outboundTag"])]; !ok {
			continue
		}
		for _, key := range []string{"domain", "domains"} {
			raw, ok := rule[key]
			if !ok {
				continue
			}
			for _, tok := range ruleDomainTokens(raw) {
				tok = strings.TrimSpace(tok)
				if strings.HasPrefix(strings.ToLower(tok), "geosite:") {
					if _, dup := seen[tok]; !dup {
						seen[tok] = struct{}{}
						out = append(out, tok)
					}
					continue
				}
				host, ok := plainDomain(tok)
				if !ok {
					continue
				}
				if _, dup := seen[host]; dup {
					continue
				}
				seen[host] = struct{}{}
				out = append(out, host)
			}
		}
	}
	return out
}

// ensureOverrideAccessLogDest 让 Sniff 改写目标后同步更新 AccessMessage.To，确保诊断日志读到真实域名而非假 IP。
func ensureOverrideAccessLogDest(doc map[string]interface{}) {
	policy, _ := doc["policy"].(map[string]interface{})
	if policy == nil {
		policy = map[string]interface{}{}
		doc["policy"] = policy
	}
	system, _ := policy["system"].(map[string]interface{})
	if system == nil {
		system = map[string]interface{}{}
		policy["system"] = system
	}
	if _, ok := system["overrideAccessLogDest"]; ok {
		return
	}
	if _, ok := system["override_access_log_dest"]; ok {
		return
	}
	system["overrideAccessLogDest"] = true
}

// directOutboundTags 返回会真拨号的 freedom 出站 tag。没有时兜底 "direct"（ensureDirectFreedomOutbound 注入的 tag）。
func directOutboundTags(doc map[string]interface{}) map[string]struct{} {
	tags := make(map[string]struct{})
	if obRaw, ok := doc["outbounds"].([]interface{}); ok {
		for _, item := range obRaw {
			ob, ok := item.(map[string]interface{})
			if !ok || !isDialFreedom(ob) {
				continue
			}
			if tag := strings.TrimSpace(asString(ob["tag"])); tag != "" {
				tags[tag] = struct{}{}
			}
		}
	}
	if len(tags) == 0 {
		tags["direct"] = struct{}{}
	}
	return tags
}

// ensureFreedomUseIPv4 让直连用内置 DNS 解析域名，不再把解析交给被 FakeDNS 劫持的系统 DNS。
// 只覆盖 AsIs：AsIs 表示「不解析、直接用传入地址」，而 TUN 传进来的正是 FakeDNS 假 IP，
// 直连拿着它真拨号只会等超时。UseIP/UseIPv4/UseIPv6 已经是「要解析」，保持用户选择。
// redirect 出站目标是本地端口，不改。
func ensureFreedomUseIPv4(doc map[string]interface{}) {
	obRaw, ok := doc["outbounds"].([]interface{})
	if !ok {
		return
	}
	for _, item := range obRaw {
		ob, ok := item.(map[string]interface{})
		if !ok || !isDialFreedom(ob) {
			continue
		}
		settings, _ := ob["settings"].(map[string]interface{})
		if settings == nil {
			settings = map[string]interface{}{}
			ob["settings"] = settings
		}
		switch strings.ToLower(strings.TrimSpace(asString(settings["domainStrategy"]))) {
		case "", "asis":
			// 空：没表态，补默认；AsIs：会照抄假 IP，必须改成解析。
			settings["domainStrategy"] = "UseIPv4"
		}
	}
}

func isDialFreedom(ob map[string]interface{}) bool {
	if strings.ToLower(strings.TrimSpace(asString(ob["protocol"]))) != "freedom" {
		return false
	}
	return !freedomRedirects(ob)
}

func freedomRedirects(ob map[string]interface{}) bool {
	settings, _ := ob["settings"].(map[string]interface{})
	if settings == nil {
		return false
	}
	if strings.TrimSpace(asString(settings["redirect"])) != "" {
		return true
	}
	return settings["destinationOverride"] != nil || settings["destination_override"] != nil
}

func ruleDomainTokens(raw interface{}) []string {
	switch v := raw.(type) {
	case string:
		return []string{v}
	case []interface{}:
		out := make([]string, 0, len(v))
		for _, x := range v {
			if s := asString(x); s != "" {
				out = append(out, s)
			}
		}
		return out
	case []string:
		return v
	}
	return nil
}

// plainDomain 取出可注入 cn DNS 的主机名。full:/domain: 去掉前缀，其余匹配语法原样拒绝。
func plainDomain(tok string) (string, bool) {
	tok = strings.TrimSpace(tok)
	lower := strings.ToLower(tok)
	switch {
	case strings.HasPrefix(lower, "full:"):
		tok = strings.TrimSpace(tok[len("full:"):])
	case strings.HasPrefix(lower, "domain:"):
		tok = strings.TrimSpace(tok[len("domain:"):])
	}
	if !isPlainDomainToken(tok) {
		return "", false
	}
	return tok, true
}

// isPlainDomainToken 判断是否为可直接用于 full:/domain: 的普通域名。
func isPlainDomainToken(tok string) bool {
	tok = strings.TrimSpace(tok)
	if tok == "" {
		return false
	}
	lower := strings.ToLower(tok)
	for _, prefix := range []string{"geosite:", "geoip:", "regexp:", "regex:", "keyword:", "ext:", "ext-domain:", "full:", "domain:", "dotless:"} {
		if strings.HasPrefix(lower, prefix) {
			return false
		}
	}
	// 排除 IP 与通配/正则形态
	if strings.ContainsAny(tok, "*[]()|\\^$") {
		return false
	}
	if net.ParseIP(tok) != nil {
		return false
	}
	return strings.Contains(tok, ".")
}

func ensureBlackholeOutbound(doc map[string]interface{}) {
	if !routingReferencesTag(doc, "blackhole") {
		return
	}
	obRaw, _ := doc["outbounds"].([]interface{})
	for _, item := range obRaw {
		ob, ok := item.(map[string]interface{})
		if !ok {
			continue
		}
		if asString(ob["tag"]) == "blackhole" {
			return
		}
	}
	obRaw = append(obRaw, map[string]interface{}{
		"protocol": "blackhole",
		"tag":      "blackhole",
		"settings": map[string]interface{}{},
	})
	doc["outbounds"] = obRaw
}

func routingReferencesTag(doc map[string]interface{}, tag string) bool {
	routing, _ := doc["routing"].(map[string]interface{})
	rules, _ := routing["rules"].([]interface{})
	for _, item := range rules {
		rule, ok := item.(map[string]interface{})
		if !ok {
			continue
		}
		if asString(rule["outboundTag"]) == tag {
			return true
		}
	}
	return false
}

func asString(v interface{}) string {
	s, _ := v.(string)
	return s
}

func portAsString(v interface{}) string {
	switch x := v.(type) {
	case string:
		return strings.TrimSpace(x)
	case float64:
		return strconv.Itoa(int(x))
	case int:
		return strconv.Itoa(x)
	case int64:
		return strconv.FormatInt(x, 10)
	case json.Number:
		return strings.TrimSpace(x.String())
	default:
		return ""
	}
}

func hasRuleListOrMapValue(v interface{}) bool {
	if v == nil {
		return false
	}
	switch x := v.(type) {
	case string:
		return strings.TrimSpace(x) != ""
	case []interface{}:
		return len(x) > 0
	case []string:
		return len(x) > 0
	case map[string]interface{}:
		return len(x) > 0
	default:
		return true
	}
}
