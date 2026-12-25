package rocket

import (
	"encoding/json"
	"net"
	"sort"
	"strconv"
	"strings"
)

// InboundSnapshot 运行配置里的入站。Port 保留原文，端口范围不会被截成单个数字。
type InboundSnapshot struct {
	ServerKey     string `json:"server_key"`
	Tag           string `json:"tag"`
	Protocol      string `json:"protocol"`
	Listen        string `json:"listen,omitempty"`
	Port          string `json:"port,omitempty"`
	Network       string `json:"network,omitempty"`
	Security      string `json:"security,omitempty"`
	Kind          string `json:"kind,omitempty"`
	Target        string `json:"target,omitempty"`
	RouteOutbound string `json:"route_outbound,omitempty"`
}

type inboundJSON struct {
	Tag      string          `json:"tag"`
	Protocol string          `json:"protocol"`
	Listen   string          `json:"listen"`
	Port     json.RawMessage `json:"port"`
	Settings json.RawMessage `json:"settings"`
	Stream   *streamJSON     `json:"streamSettings"`
}

type routingRuleJSON struct {
	InboundTag  json.RawMessage `json:"inboundTag"`
	OutboundTag string          `json:"outboundTag"`
	BalancerTag string          `json:"balancerTag"`
	Domain      json.RawMessage `json:"domain"`
	Domains     json.RawMessage `json:"domains"`
	IP          json.RawMessage `json:"ip"`
	Port        json.RawMessage `json:"port"`
}

type reverseBridgeJSON struct {
	Tag    string `json:"tag"`
	Domain string `json:"domain"`
}

// ListInbounds 从各实例 RawJSON 抽出入站，含 services.tun。
func ListInbounds(rs *RS) []InboundSnapshot {
	if rs == nil {
		return nil
	}
	servers := rs.ServerSnapshot()
	if len(servers) == 0 {
		return nil
	}
	keys := make([]string, 0, len(servers))
	for key, srv := range servers {
		if srv != nil {
			keys = append(keys, key)
		}
	}
	sort.Strings(keys)
	var out []InboundSnapshot
	for _, key := range keys {
		out = append(out, getParsedServerMeta(key, servers[key].RawJSON).inbounds...)
	}
	return out
}

// ParseInbounds 解析单个实例 JSON 的 inbounds、services.tun 与 reverse.bridges，并推导目标与最终出站。
func ParseInbounds(serverKey, raw string) []InboundSnapshot {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil
	}
	var doc struct {
		Inbounds  []inboundJSON  `json:"inbounds"`
		Outbounds []outboundJSON `json:"outbounds"`
		Routing   struct {
			Rules []routingRuleJSON `json:"rules"`
		} `json:"routing"`
		Reverse struct {
			Bridges []reverseBridgeJSON `json:"bridges"`
		} `json:"reverse"`
		Services struct {
			TUN *struct {
				Tag  string `json:"tag"`
				Name string `json:"name"`
			} `json:"tun"`
		} `json:"services"`
	}
	if err := json.Unmarshal([]byte(raw), &doc); err != nil {
		return nil
	}

	loopbacks := make(map[string]string)
	redirects := make(map[string]string)
	for _, ob := range doc.Outbounds {
		tag := strings.TrimSpace(ob.Tag)
		proto := strings.ToLower(strings.TrimSpace(ob.Protocol))
		if tag == "" || len(ob.Settings) == 0 {
			continue
		}
		switch proto {
		case "loopback":
			var s struct {
				InboundTag string `json:"inboundTag"`
			}
			if json.Unmarshal(ob.Settings, &s) == nil {
				if next := strings.TrimSpace(s.InboundTag); next != "" {
					loopbacks[tag] = next
				}
			}
		case "freedom":
			var s struct {
				Redirect string `json:"redirect"`
			}
			if json.Unmarshal(ob.Settings, &s) == nil {
				if addr := strings.TrimSpace(s.Redirect); addr != "" {
					redirects[tag] = addr
				}
			}
		}
	}

	out := make([]InboundSnapshot, 0, len(doc.Inbounds)+1+len(doc.Reverse.Bridges))
	for i, in := range doc.Inbounds {
		item := snapshotFromInbound(serverKey, i, in)
		if item.Protocol == "" && item.Port == "" {
			continue
		}
		if item.Kind != "tun" && item.Kind != "internal" {
			item.RouteOutbound = resolveInboundOutbound(item.Tag, doc.Routing.Rules, loopbacks)
		}
		out = append(out, item)
	}
	if tun := doc.Services.TUN; tun != nil {
		tag := strings.TrimSpace(tun.Tag)
		if tag == "" {
			tag = "tun"
		}
		out = append(out, InboundSnapshot{
			ServerKey: serverKey,
			Tag:       tag,
			Protocol:  "tun",
			Listen:    strings.TrimSpace(tun.Name),
			Kind:      "tun",
		})
	}
	for _, bridge := range doc.Reverse.Bridges {
		out = append(out, expandReverseBridge(serverKey, bridge, doc.Routing.Rules, redirects, loopbacks)...)
	}
	return out
}

func classifyInboundKind(protocol, tag string) string {
	switch protocol {
	case "tun":
		return "tun"
	}
	if tag == "tun-dns-in" {
		return "internal"
	}
	switch protocol {
	case "dokodemo-door":
		return "mapping"
	case "http", "socks", "mixed":
		return "proxy"
	case "reverse":
		return "reverse"
	default:
		return "other"
	}
}

func snapshotFromInbound(serverKey string, idx int, in inboundJSON) InboundSnapshot {
	item := InboundSnapshot{
		ServerKey: serverKey,
		Tag:       strings.TrimSpace(in.Tag),
		Protocol:  strings.ToLower(strings.TrimSpace(in.Protocol)),
		Listen:    strings.TrimSpace(in.Listen),
		Port:      portText(in.Port),
	}
	if item.Tag == "" {
		item.Tag = "(" + strconv.Itoa(idx) + ")"
	}
	item.Kind = classifyInboundKind(item.Protocol, item.Tag)
	if in.Stream != nil {
		item.Network = strings.TrimSpace(in.Stream.Network)
		item.Security = strings.TrimSpace(in.Stream.Security)
	}
	if len(in.Settings) > 0 {
		var settings struct {
			Network string `json:"network"`
			Address string `json:"address"`
			Port    int    `json:"port"`
		}
		_ = json.Unmarshal(in.Settings, &settings)
		if item.Network == "" {
			item.Network = strings.TrimSpace(settings.Network)
		}
		if item.Protocol == "dokodemo-door" {
			addr := strings.TrimSpace(settings.Address)
			if addr != "" {
				if settings.Port > 0 {
					item.Target = net.JoinHostPort(addr, strconv.Itoa(settings.Port))
				} else {
					item.Target = addr
				}
			}
		}
	}
	return item
}

func resolveInboundOutbound(inboundTag string, rules []routingRuleJSON, loopbacks map[string]string) string {
	if inboundTag == "" || len(rules) == 0 {
		return ""
	}
	visited := map[string]struct{}{inboundTag: {}}
	curInbound := inboundTag
	last := ""
	for hop := 0; hop < 4; hop++ {
		nextOut := matchRuleOutbound(curInbound, rules)
		if nextOut == "" {
			return last
		}
		last = nextOut
		nextInbound, isLoop := loopbacks[nextOut]
		if !isLoop || nextInbound == "" {
			return nextOut
		}
		if _, seen := visited[nextInbound]; seen {
			return nextOut
		}
		visited[nextInbound] = struct{}{}
		curInbound = nextInbound
	}
	return last
}

func matchRuleOutbound(inboundTag string, rules []routingRuleJSON) string {
	fallback := ""
	for _, r := range rules {
		tags := splitRuleInboundTags(r.InboundTag)
		if !containsString(tags, inboundTag) {
			continue
		}
		target := strings.TrimSpace(r.OutboundTag)
		if target == "" {
			target = strings.TrimSpace(r.BalancerTag)
		}
		if target == "" {
			continue
		}
		portStr := rawScalarOrListText(r.Port)
		if isHijackOutbound(target) && isInternalHijackPort(portStr) {
			continue
		}
		hasFineFilter := hasRuleFilter(r.Domain) || hasRuleFilter(r.Domains) || hasRuleFilter(r.IP) || hasRuleFilter(r.Port)
		if !hasFineFilter {
			if !isHijackOutbound(target) {
				return target
			}
			if fallback == "" {
				fallback = target
			}
			continue
		}
		if fallback == "" && !isHijackOutbound(target) {
			fallback = target
		}
	}
	return fallback
}

func isHijackOutbound(tag string) bool {
	return tag == "dns-out" || tag == "blackhole"
}

func isInternalHijackPort(portStr string) bool {
	if portStr == "" {
		return false
	}
	for _, part := range strings.Split(portStr, ",") {
		switch strings.TrimSpace(part) {
		case "53", "123", "443":
			return true
		}
	}
	return false
}

func expandReverseBridge(serverKey string, bridge reverseBridgeJSON, rules []routingRuleJSON, redirects, loopbacks map[string]string) []InboundSnapshot {
	bTag := strings.TrimSpace(bridge.Tag)
	bDomain := strings.TrimSpace(bridge.Domain)
	if bTag == "" {
		return nil
	}

	tunnelRuleIdx := -1
	tunnelOut := ""
	firstNonRedirOut := ""
	firstNonRedirIdx := -1
	for i, r := range rules {
		if !containsString(splitRuleInboundTags(r.InboundTag), bTag) {
			continue
		}
		outTag := strings.TrimSpace(r.OutboundTag)
		if outTag == "" {
			outTag = strings.TrimSpace(r.BalancerTag)
		}
		if bDomain != "" && ruleMatchesBridgeDomain(r, bDomain) {
			tunnelRuleIdx = i
			tunnelOut = resolveLoopbackChain(outTag, rules, loopbacks)
			break
		}
		if _, isRedir := redirects[outTag]; !isRedir && firstNonRedirOut == "" && outTag != "" {
			firstNonRedirIdx = i
			firstNonRedirOut = outTag
		}
	}
	if tunnelOut == "" && firstNonRedirOut != "" {
		tunnelRuleIdx = firstNonRedirIdx
		tunnelOut = resolveLoopbackChain(firstNonRedirOut, rules, loopbacks)
	}

	var services []InboundSnapshot
	for i, r := range rules {
		if i == tunnelRuleIdx {
			continue
		}
		if !containsString(splitRuleInboundTags(r.InboundTag), bTag) {
			continue
		}
		outTag := strings.TrimSpace(r.OutboundTag)
		if outTag == "" {
			outTag = strings.TrimSpace(r.BalancerTag)
		}
		redirAddr, isRedir := redirects[outTag]
		portStr := rawScalarOrListText(r.Port)
		if !isRedir && portStr == "" {
			continue
		}
		services = append(services, InboundSnapshot{
			ServerKey:     serverKey,
			Tag:           outTag,
			Protocol:      "reverse",
			Kind:          "reverse",
			Port:          portStr,
			Target:        redirAddr,
			RouteOutbound: tunnelOut,
		})
	}
	if len(services) > 0 {
		return services
	}
	return []InboundSnapshot{{
		ServerKey:     serverKey,
		Tag:           bTag,
		Protocol:      "reverse",
		Kind:          "reverse",
		Listen:        bDomain,
		RouteOutbound: tunnelOut,
	}}
}

func resolveLoopbackChain(outTag string, rules []routingRuleJSON, loopbacks map[string]string) string {
	if outTag == "" {
		return ""
	}
	nextInbound, ok := loopbacks[outTag]
	if !ok || nextInbound == "" {
		return outTag
	}
	if resolved := resolveInboundOutbound(nextInbound, rules, loopbacks); resolved != "" {
		return resolved
	}
	return outTag
}

func ruleMatchesBridgeDomain(r routingRuleJSON, bridgeDomain string) bool {
	want := strings.ToLower(bridgeDomain)
	wantFull := "full:" + want
	for _, raw := range []json.RawMessage{r.Domain, r.Domains} {
		for _, tok := range parseStringList(raw) {
			lower := strings.ToLower(tok)
			if lower == want || lower == wantFull {
				return true
			}
		}
	}
	return false
}

func splitRuleInboundTags(raw json.RawMessage) []string {
	var out []string
	for _, item := range parseStringList(raw) {
		for _, part := range strings.Split(item, ",") {
			if s := strings.TrimSpace(part); s != "" {
				out = append(out, s)
			}
		}
	}
	return out
}

func parseStringList(raw json.RawMessage) []string {
	raw = json.RawMessage(strings.TrimSpace(string(raw)))
	if len(raw) == 0 || string(raw) == "null" {
		return nil
	}
	var s string
	if json.Unmarshal(raw, &s) == nil {
		if s = strings.TrimSpace(s); s != "" {
			return []string{s}
		}
		return nil
	}
	var list []string
	if json.Unmarshal(raw, &list) == nil {
		out := make([]string, 0, len(list))
		for _, item := range list {
			if s := strings.TrimSpace(item); s != "" {
				out = append(out, s)
			}
		}
		return out
	}
	return nil
}

func hasRuleFilter(raw json.RawMessage) bool {
	raw = json.RawMessage(strings.TrimSpace(string(raw)))
	if len(raw) == 0 || string(raw) == "null" {
		return false
	}
	if string(raw) == `""` || string(raw) == "[]" {
		return false
	}
	return true
}

func rawScalarOrListText(raw json.RawMessage) string {
	raw = json.RawMessage(strings.TrimSpace(string(raw)))
	if len(raw) == 0 || string(raw) == "null" {
		return ""
	}
	var n int
	if json.Unmarshal(raw, &n) == nil && n > 0 {
		return strconv.Itoa(n)
	}
	var s string
	if json.Unmarshal(raw, &s) == nil {
		return strings.TrimSpace(s)
	}
	var list []string
	if json.Unmarshal(raw, &list) == nil {
		return strings.TrimSpace(strings.Join(list, ","))
	}
	return ""
}

func containsString(list []string, target string) bool {
	for _, s := range list {
		if s == target {
			return true
		}
	}
	return false
}

func portText(raw json.RawMessage) string {
	raw = json.RawMessage(strings.TrimSpace(string(raw)))
	if len(raw) == 0 || string(raw) == "null" {
		return ""
	}
	var n int
	if json.Unmarshal(raw, &n) == nil && n > 0 {
		return strconv.Itoa(n)
	}
	var s string
	if json.Unmarshal(raw, &s) == nil {
		return strings.TrimSpace(s)
	}
	return ""
}
