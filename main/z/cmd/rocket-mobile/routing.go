package main

import (
	"encoding/json"
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"

	"github.com/v2fly/v2ray-core/v5/main/z/configmerge"
	"github.com/v2fly/v2ray-core/v5/main/z/rvstore"
)

const (
	RouteModeBlacklist = "blacklist"
	RouteModeWhitelist = "whitelist"
	RouteModeGlobal    = "global"

	LanSocksInboundTag = "lan-socks-in"
	LanHTTPInboundTag  = "lan-http-in"
	LanSocksPort       = 10808
	LanHTTPPort        = 10809
)

type MobileOptions struct {
	BlockQuic        bool
	LanShare         bool
	PreResolvedHosts map[string][]string
}

var currentEuid = os.Geteuid

type OutboundNode struct {
	Tag       string `json:"tag"`
	Protocol  string `json:"protocol"`
	Address   string `json:"address"`
	Port      int    `json:"port"`
	ServerKey string `json:"server_key"`
	LatencyMs int64  `json:"latency_ms"`
}

type MappingItem struct {
	Kind   string `json:"kind"` // "mapping" | "proxy" | "reverse"
	Tag    string `json:"tag"`
	Listen string `json:"listen"`
	Target string `json:"target"`
}

var localOutboundProtocols = map[string]struct{}{
	"":          {},
	"freedom":   {},
	"direct":    {},
	"blackhole": {},
	"block":     {},
	"dns":       {},
	"loopback":  {},
	"tun":       {},
}

func normalizeRouteMode(mode string) string {
	switch strings.ToLower(strings.TrimSpace(mode)) {
	case RouteModeWhitelist:
		return RouteModeWhitelist
	case RouteModeGlobal:
		return RouteModeGlobal
	default:
		return RouteModeBlacklist
	}
}

func PrepareMobileServerJSON(rawJSON string, isTunOwner bool, routeMode string, selectedOutbound string) (merged string, nodes []OutboundNode, mappings []MappingItem, err error) {
	return PrepareMobileServerJSONWithOptions(rawJSON, isTunOwner, routeMode, selectedOutbound, MobileOptions{
		BlockQuic: true,
		LanShare:  false,
	})
}

func PrepareMobileServerJSONWithHosts(rawJSON string, isTunOwner bool, routeMode string, selectedOutbound string, preResolvedHosts map[string][]string) (merged string, nodes []OutboundNode, mappings []MappingItem, err error) {
	return PrepareMobileServerJSONWithOptions(rawJSON, isTunOwner, routeMode, selectedOutbound, MobileOptions{
		BlockQuic:        true,
		LanShare:         false,
		PreResolvedHosts: preResolvedHosts,
	})
}

func PrepareMobileServerJSONWithOptions(rawJSON string, isTunOwner bool, routeMode string, selectedOutbound string, opts MobileOptions) (merged string, nodes []OutboundNode, mappings []MappingItem, err error) {
	trimmed := strings.TrimSpace(rawJSON)
	if trimmed == "" {
		return "", nil, nil, fmt.Errorf("empty server config json")
	}
	var doc map[string]any
	if err := json.Unmarshal([]byte(trimmed), &doc); err != nil {
		return "", nil, nil, fmt.Errorf("parse server config json: %w", err)
	}
	if doc == nil {
		return "", nil, nil, fmt.Errorf("server config json must be an object")
	}

	nodes = stripSockoptAndExtractNodes(doc)
	mappings = extractMappings(doc)

	// 桌面服务端配置常带 Windows/Linux 日志路径（如 d:/zyq.log），移动端统一收口到 stderr 环形日志缓冲。
	doc["log"] = map[string]any{"loglevel": "warning"}

	if currentEuid() != 0 {
		dropPrivilegedInbounds(doc)
	}

	sanitizedBytes, err := json.Marshal(doc)
	if err != nil {
		return "", nil, nil, err
	}
	sanitized := string(sanitizedBytes)

	profile := rvstore.TunProfile{
		Use: true,
		Services: map[string]any{
			"name": "tun0",
			"tag":  "tun-in",
			"mtu":  1500,
		},
	}

	if !isTunOwner {
		out, err := configmerge.ApplyTunProfileNonOwner(sanitized, profile)
		if err != nil {
			return "", nil, nil, err
		}
		out, err = configmerge.StripRocketTunFieldsForLoad(out)
		if err != nil {
			return "", nil, nil, err
		}
		return out, nodes, mappings, nil
	}

	out, err := configmerge.ApplyTunProfile(sanitized, profile)
	if err != nil {
		return "", nil, nil, err
	}
	out, err = configmerge.ApplyTunOwnerPolicy(out)
	if err != nil {
		return "", nil, nil, err
	}

	mode := normalizeRouteMode(routeMode)
	selected := strings.TrimSpace(selectedOutbound)

	var ownerDoc map[string]any
	if err := json.Unmarshal([]byte(out), &ownerDoc); err != nil {
		return "", nil, nil, err
	}

	remoteTags := make(map[string]struct{}, len(nodes))
	firstRemoteTag := ""
	for _, n := range nodes {
		if n.Tag != "" {
			remoteTags[n.Tag] = struct{}{}
			if firstRemoteTag == "" {
				firstRemoteTag = n.Tag
			}
		}
	}

	selectedValid := false
	if selected != "" {
		_, selectedValid = remoteTags[selected]
	}

	targetProxy := firstRemoteTag
	if selectedValid {
		targetProxy = selected
		rewriteRemoteOutboundRules(ownerDoc, remoteTags, selected)
	}

	tunTag := tunTagFromDoc(ownerDoc)
	directTag := findDirectOutboundTag(ownerDoc)

	clientInboundTags := []string{tunTag}
	if opts.LanShare {
		injectLanShareInbounds(ownerDoc)
		clientInboundTags = append(clientInboundTags, LanSocksInboundTag, LanHTTPInboundTag)
	}

	// Remove default QUIC rules inserted by ApplyTunOwnerPolicy so we can place
	// mode-specific QUIC blocking cleanly (or omit entirely when BlockQuic=false).
	removeTunQUICRules(ownerDoc, tunTag)

	blockTag := ""
	if opts.BlockQuic {
		blockTag = ensureBlockOutbound(ownerDoc)
	}

	switch mode {
	case RouteModeWhitelist:
		removeUnconditionalTunDirectRules(ownerDoc, tunTag, directTag)
		removeTunFakeDNSProxyRules(ownerDoc, tunTag)
		profile.FakeDNSDomains = []string{"geosite:geolocation-!cn", "geosite:gfw", "geosite:google"}
		if targetProxy != "" {
			appendRule(ownerDoc, map[string]any{
				"type":        "field",
				"inboundTag":  stringsToAnySlice(clientInboundTags),
				"ip":          []any{"geoip:private"},
				"outboundTag": directTag,
			})
			appendRule(ownerDoc, map[string]any{
				"type":        "field",
				"inboundTag":  stringsToAnySlice(clientInboundTags),
				"domain":      []any{"geosite:geolocation-!cn", "geosite:gfw", "geosite:google"},
				"outboundTag": targetProxy,
			})
			appendRule(ownerDoc, map[string]any{
				"type":        "field",
				"inboundTag":  stringsToAnySlice(clientInboundTags),
				"domain":      []any{"geosite:cn"},
				"outboundTag": directTag,
			})
			appendRule(ownerDoc, map[string]any{
				"type":        "field",
				"inboundTag":  stringsToAnySlice(clientInboundTags),
				"ip":          []any{"geoip:cn"},
				"outboundTag": directTag,
			})
			if opts.BlockQuic && blockTag != "" {
				appendRule(ownerDoc, map[string]any{
					"type":        "field",
					"inboundTag":  stringsToAnySlice(clientInboundTags),
					"network":     "udp",
					"port":        "443",
					"outboundTag": blockTag,
				})
			}
			appendRule(ownerDoc, map[string]any{
				"type":        "field",
				"inboundTag":  stringsToAnySlice(clientInboundTags),
				"outboundTag": targetProxy,
			})
		}
	case RouteModeGlobal:
		removeUnconditionalTunDirectRules(ownerDoc, tunTag, directTag)
		removeTunFakeDNSProxyRules(ownerDoc, tunTag)
		profile.FakeDNSDomains = []string{"geosite:geolocation-!cn"}
		if targetProxy != "" {
			appendRule(ownerDoc, map[string]any{
				"type":        "field",
				"inboundTag":  stringsToAnySlice(clientInboundTags),
				"ip":          []any{"geoip:private"},
				"outboundTag": directTag,
			})
			if opts.BlockQuic && blockTag != "" {
				appendRule(ownerDoc, map[string]any{
					"type":        "field",
					"inboundTag":  stringsToAnySlice(clientInboundTags),
					"network":     "udp",
					"port":        "443",
					"outboundTag": blockTag,
				})
			}
			appendRule(ownerDoc, map[string]any{
				"type":        "field",
				"inboundTag":  stringsToAnySlice(clientInboundTags),
				"outboundTag": targetProxy,
			})
		}
	default:
		// blacklist: keep existing rules (selectedOutbound rewrite already applied).
		ensureGoogleCompanionProxyRule(ownerDoc, tunTag, clientInboundTags, remoteTags)
		if opts.BlockQuic && blockTag != "" {
			prependRule(ownerDoc, map[string]any{
				"type":        "field",
				"inboundTag":  stringsToAnySlice(clientInboundTags),
				"network":     "udp",
				"port":        "443",
				"ip":          []any{"198.18.0.0/15", "fc00::/18"},
				"outboundTag": blockTag,
			})
			proxyDomains := collectProxyRuleDomains(ownerDoc, remoteTags)
			if len(proxyDomains) > 0 {
				prependRule(ownerDoc, map[string]any{
					"type":        "field",
					"inboundTag":  stringsToAnySlice(clientInboundTags),
					"network":     "udp",
					"port":        "443",
					"domain":      stringsToAnySlice(proxyDomains),
					"outboundTag": blockTag,
				})
			}
		}
	}

	ownerBytes, err := json.Marshal(ownerDoc)
	if err != nil {
		return "", nil, nil, err
	}
	out, err = configmerge.ApplyTunOwnerDNSPolicy(string(ownerBytes), profile)
	if err != nil {
		return "", nil, nil, err
	}
	var finalDoc map[string]any
	if err := json.Unmarshal([]byte(out), &finalDoc); err != nil {
		return "", nil, nil, err
	}
	if finalDoc != nil {
		if opts.LanShare {
			expandTunInboundTags(finalDoc, tunTag, clientInboundTags)
		}
		injectMobileStrictCNDNS(finalDoc)
		injectMobileDNSHosts(finalDoc, opts.PreResolvedHosts)
		finalBytes, err := json.Marshal(finalDoc)
		if err != nil {
			return "", nil, nil, err
		}
		out = string(finalBytes)
	}
	out, err = configmerge.StripRocketTunFieldsForLoad(out)
	if err != nil {
		return "", nil, nil, err
	}
	return out, nodes, mappings, nil
}

func injectLanShareInbounds(doc map[string]any) {
	inbounds, _ := doc["inbounds"].([]any)
	filtered := make([]any, 0, len(inbounds)+2)
	droppedTagMap := map[string]string{}
	for _, entry := range inbounds {
		in, ok := entry.(map[string]any)
		if !ok {
			filtered = append(filtered, entry)
			continue
		}
		tag := strings.TrimSpace(asString(in["tag"]))
		port := asInt(in["port"])
		if tag == LanSocksInboundTag || port == LanSocksPort {
			if tag != "" && tag != LanSocksInboundTag {
				droppedTagMap[tag] = LanSocksInboundTag
			}
			continue
		}
		if tag == LanHTTPInboundTag || port == LanHTTPPort {
			if tag != "" && tag != LanHTTPInboundTag {
				droppedTagMap[tag] = LanHTTPInboundTag
			}
			continue
		}
		filtered = append(filtered, in)
	}
	filtered = append(filtered,
		map[string]any{
			"tag":      LanSocksInboundTag,
			"listen":   "0.0.0.0",
			"port":     LanSocksPort,
			"protocol": "socks",
			"settings": map[string]any{
				"auth": "noauth",
				"udp":  true,
			},
			"sniffing": map[string]any{
				"enabled":      true,
				"destOverride": []any{"http", "tls", "quic"},
				"routeOnly":    true,
			},
		},
		map[string]any{
			"tag":      LanHTTPInboundTag,
			"listen":   "0.0.0.0",
			"port":     LanHTTPPort,
			"protocol": "http",
			"settings": map[string]any{},
			"sniffing": map[string]any{
				"enabled":      true,
				"destOverride": []any{"http", "tls", "quic"},
				"routeOnly":    true,
			},
		},
	)
	doc["inbounds"] = filtered
	if len(droppedTagMap) > 0 {
		rewriteInboundTagRefs(doc, droppedTagMap)
	}
}

func rewriteInboundTagRefs(doc map[string]any, replacements map[string]string) {
	routing, _ := doc["routing"].(map[string]any)
	if routing == nil {
		return
	}
	rules, _ := routing["rules"].([]any)
	for _, item := range rules {
		rule, ok := item.(map[string]any)
		if !ok {
			continue
		}
		raw, exists := rule["inboundTag"]
		if !exists || raw == nil {
			continue
		}
		var tags []string
		switch v := raw.(type) {
		case string:
			for _, part := range strings.Split(v, ",") {
				if t := strings.TrimSpace(part); t != "" {
					tags = append(tags, t)
				}
			}
		case []any:
			for _, entry := range v {
				if t := strings.TrimSpace(asString(entry)); t != "" {
					tags = append(tags, t)
				}
			}
		default:
			continue
		}
		changed := false
		seen := make(map[string]struct{}, len(tags))
		out := make([]any, 0, len(tags))
		for _, t := range tags {
			if repl, ok := replacements[t]; ok {
				t = repl
				changed = true
			}
			if _, dup := seen[t]; !dup {
				seen[t] = struct{}{}
				out = append(out, t)
			}
		}
		if changed {
			rule["inboundTag"] = out
		}
	}
}

func expandTunInboundTags(doc map[string]any, tunTag string, clientInboundTags []string) {
	if len(clientInboundTags) <= 1 {
		return
	}
	routing, _ := doc["routing"].(map[string]any)
	if routing == nil {
		return
	}
	rules, _ := routing["rules"].([]any)
	for _, item := range rules {
		rule, ok := item.(map[string]any)
		if !ok {
			continue
		}
		raw, exists := rule["inboundTag"]
		if !exists || raw == nil {
			continue
		}
		var tags []string
		hasTun := false
		switch v := raw.(type) {
		case string:
			for _, part := range strings.Split(v, ",") {
				t := strings.TrimSpace(part)
				if t == "" {
					continue
				}
				tags = append(tags, t)
				if t == tunTag {
					hasTun = true
				}
			}
		case []any:
			for _, entry := range v {
				t := strings.TrimSpace(asString(entry))
				if t == "" {
					continue
				}
				tags = append(tags, t)
				if t == tunTag {
					hasTun = true
				}
			}
		default:
			continue
		}
		if !hasTun {
			continue
		}
		seen := make(map[string]struct{}, len(tags)+len(clientInboundTags))
		merged := make([]any, 0, len(tags)+len(clientInboundTags))
		for _, t := range tags {
			if _, dup := seen[t]; !dup {
				seen[t] = struct{}{}
				merged = append(merged, t)
			}
		}
		for _, t := range clientInboundTags {
			if _, dup := seen[t]; !dup {
				seen[t] = struct{}{}
				merged = append(merged, t)
			}
		}
		rule["inboundTag"] = merged
	}
}

func injectMobileStrictCNDNS(doc map[string]any) {
	dnsCfg, ok := doc["dns"].(map[string]any)
	if !ok || dnsCfg == nil {
		return
	}
	servers, _ := dnsCfg["servers"].([]any)
	if len(servers) == 0 {
		return
	}
	cnAddr := ""
	for _, entry := range servers {
		srv, ok := entry.(map[string]any)
		if !ok {
			continue
		}
		if sliceContainsString(srv["expectIPs"], "geoip:cn") && sliceContainsString(srv["domains"], "geosite:cn") {
			return
		}
		if cnAddr == "" && strings.TrimSpace(asString(srv["tag"])) == "tun-dns-cn" {
			cnAddr = strings.TrimSpace(asString(srv["address"]))
		}
	}
	if cnAddr == "" {
		cnAddr = "223.5.5.5"
	}
	strict := map[string]any{
		"address":      cnAddr,
		"domains":      []any{"geosite:cn"},
		"expectIPs":    []any{"geoip:cn"},
		"skipFallback": true,
	}
	for _, entry := range servers {
		srv, ok := entry.(map[string]any)
		if !ok {
			continue
		}
		tag := strings.TrimSpace(asString(srv["tag"]))
		if tag != "tun-dns-cn" && !strings.HasPrefix(tag, "tun-dns-cn-") {
			continue
		}
		filtered := filterOutString(srv["domains"], "geosite:cn")
		if len(filtered) == 0 {
			delete(srv, "domains")
		} else {
			srv["domains"] = filtered
		}
	}
	dnsCfg["servers"] = append([]any{strict}, servers...)
}

func filterOutString(raw any, drop string) []any {
	var out []any
	switch v := raw.(type) {
	case string:
		if s := strings.TrimSpace(v); s != "" && !strings.EqualFold(s, drop) {
			out = append(out, s)
		}
	case []any:
		for _, item := range v {
			if s := strings.TrimSpace(asString(item)); s != "" && !strings.EqualFold(s, drop) {
				out = append(out, item)
			}
		}
	case []string:
		for _, item := range v {
			if s := strings.TrimSpace(item); s != "" && !strings.EqualFold(s, drop) {
				out = append(out, s)
			}
		}
	}
	return out
}

func sliceContainsString(raw any, want string) bool {
	switch v := raw.(type) {
	case string:
		return strings.TrimSpace(v) == want
	case []any:
		for _, item := range v {
			if strings.TrimSpace(asString(item)) == want {
				return true
			}
		}
	case []string:
		for _, item := range v {
			if strings.TrimSpace(item) == want {
				return true
			}
		}
	}
	return false
}

func stringsToAnySlice(items []string) []any {
	out := make([]any, len(items))
	for i, s := range items {
		out[i] = s
	}
	return out
}

func ensureBlockOutbound(doc map[string]any) string {
	obRaw, _ := doc["outbounds"].([]any)
	for _, entry := range obRaw {
		ob, ok := entry.(map[string]any)
		if !ok {
			continue
		}
		proto := strings.ToLower(strings.TrimSpace(asString(ob["protocol"])))
		if proto == "blackhole" {
			tag := strings.TrimSpace(asString(ob["tag"]))
			if tag == "" {
				tag = "block"
				ob["tag"] = tag
			}
			return tag
		}
	}
	obRaw = append(obRaw, map[string]any{
		"tag":      "block",
		"protocol": "blackhole",
	})
	doc["outbounds"] = obRaw
	return "block"
}

func removeTunQUICRules(doc map[string]any, tunTag string) {
	routing, _ := doc["routing"].(map[string]any)
	if routing == nil {
		return
	}
	rules, _ := routing["rules"].([]any)
	kept := make([]any, 0, len(rules))
	for _, item := range rules {
		rule, ok := item.(map[string]any)
		if !ok {
			kept = append(kept, item)
			continue
		}
		if ruleMatchesInboundTag(rule, tunTag) &&
			strings.EqualFold(strings.TrimSpace(asString(rule["network"])), "udp") &&
			portRawString(rule["port"]) == "443" {
			outTag := strings.ToLower(strings.TrimSpace(asString(rule["outboundTag"])))
			if outTag == "blackhole" || outTag == "block" {
				continue
			}
			if sliceContainsString(rule["ip"], "geoip:cn") {
				continue
			}
		}
		kept = append(kept, item)
	}
	routing["rules"] = kept
}

func removeTunFakeDNSProxyRules(doc map[string]any, tunTag string) {
	routing, _ := doc["routing"].(map[string]any)
	if routing == nil {
		return
	}
	rules, _ := routing["rules"].([]any)
	kept := make([]any, 0, len(rules))
	for _, item := range rules {
		rule, ok := item.(map[string]any)
		if !ok {
			kept = append(kept, item)
			continue
		}
		if ruleMatchesInboundTag(rule, tunTag) &&
			!hasNonEmpty(rule["domain"]) &&
			!hasNonEmpty(rule["domains"]) &&
			!hasNonEmpty(rule["port"]) &&
			!hasNonEmpty(rule["network"]) &&
			isOnlyFakeDNSIPRule(rule["ip"]) {
			continue
		}
		kept = append(kept, item)
	}
	routing["rules"] = kept
}

func isOnlyFakeDNSIPRule(raw any) bool {
	switch v := raw.(type) {
	case string:
		return strings.TrimSpace(v) == "198.18.0.0/15"
	case []any:
		return len(v) == 1 && strings.TrimSpace(asString(v[0])) == "198.18.0.0/15"
	case []string:
		return len(v) == 1 && strings.TrimSpace(v[0]) == "198.18.0.0/15"
	default:
		return false
	}
}

func collectProxyRuleDomains(doc map[string]any, remoteTags map[string]struct{}) []string {
	routing, _ := doc["routing"].(map[string]any)
	if routing == nil {
		return nil
	}
	rules, _ := routing["rules"].([]any)
	seen := make(map[string]struct{})
	var out []string
	for _, item := range rules {
		rule, ok := item.(map[string]any)
		if !ok {
			continue
		}
		outTag := strings.TrimSpace(asString(rule["outboundTag"]))
		if _, isRemote := remoteTags[outTag]; !isRemote {
			continue
		}
		for _, key := range []string{"domain", "domains"} {
			raw, exists := rule[key]
			if !exists || raw == nil {
				continue
			}
			switch v := raw.(type) {
			case string:
				d := strings.TrimSpace(v)
				if d != "" {
					if _, dup := seen[d]; !dup {
						seen[d] = struct{}{}
						out = append(out, d)
					}
				}
			case []any:
				for _, entry := range v {
					d := strings.TrimSpace(asString(entry))
					if d != "" {
						if _, dup := seen[d]; !dup {
							seen[d] = struct{}{}
							out = append(out, d)
						}
					}
				}
			case []string:
				for _, entry := range v {
					d := strings.TrimSpace(entry)
					if d != "" {
						if _, dup := seen[d]; !dup {
							seen[d] = struct{}{}
							out = append(out, d)
						}
					}
				}
			}
		}
	}
	return out
}

func ensureGoogleCompanionProxyRule(doc map[string]any, tunTag string, clientInboundTags []string, remoteTags map[string]struct{}) {
	routing, _ := doc["routing"].(map[string]any)
	if routing == nil {
		return
	}
	rules, _ := routing["rules"].([]any)
	if len(rules) == 0 {
		return
	}
	gfwIdx := -1
	gfwOutTag := ""
	for i, item := range rules {
		rule, ok := item.(map[string]any)
		if !ok || !ruleMatchesInboundTag(rule, tunTag) {
			continue
		}
		outTag := strings.TrimSpace(asString(rule["outboundTag"]))
		if _, isRemote := remoteTags[outTag]; !isRemote {
			continue
		}
		if sliceContainsString(rule["domain"], "geosite:google") || sliceContainsString(rule["domains"], "geosite:google") {
			return
		}
		if gfwIdx < 0 && (sliceContainsString(rule["domain"], "geosite:gfw") || sliceContainsString(rule["domains"], "geosite:gfw")) {
			gfwIdx = i
			gfwOutTag = outTag
		}
	}
	if gfwIdx < 0 || gfwOutTag == "" {
		return
	}
	companion := map[string]any{
		"type":        "field",
		"inboundTag":  stringsToAnySlice(clientInboundTags),
		"domain":      []any{"geosite:google"},
		"outboundTag": gfwOutTag,
	}
	updated := make([]any, 0, len(rules)+1)
	updated = append(updated, rules[:gfwIdx+1]...)
	updated = append(updated, companion)
	updated = append(updated, rules[gfwIdx+1:]...)
	routing["rules"] = updated
}

func prependRule(doc map[string]any, rule map[string]any) {
	routing, _ := doc["routing"].(map[string]any)
	if routing == nil {
		routing = map[string]any{}
		doc["routing"] = routing
	}
	rules, _ := routing["rules"].([]any)
	routing["rules"] = append([]any{rule}, rules...)
}

func injectMobileDNSHosts(doc map[string]any, preResolvedHosts map[string][]string) {
	dnsCfg, ok := doc["dns"].(map[string]any)
	if !ok || dnsCfg == nil {
		dnsCfg = map[string]any{}
		doc["dns"] = dnsCfg
	}
	hosts, ok := dnsCfg["hosts"].(map[string]any)
	if !ok || hosts == nil {
		hosts = map[string]any{}
		dnsCfg["hosts"] = hosts
	}

	defaults := map[string]any{
		"domain:googleapis.cn": "googleapis.com",
		"dot.pub":              []string{"1.12.12.12", "120.53.53.53"},
		"doh.pub":              []string{"1.12.12.12", "120.53.53.53"},
		"dns.alidns.com":       []string{"223.5.5.5", "223.6.6.6"},
		"one.one.one.one":      []string{"1.1.1.1", "1.0.0.1"},
		"dns.cloudflare.com":   []string{"104.16.132.229", "104.16.133.229"},
		"cloudflare-dns.com":   []string{"104.16.248.249", "104.16.249.249"},
		"dns.google":           []string{"8.8.8.8", "8.8.4.4"},
		"dns.quad9.net":        []string{"9.9.9.9", "149.112.112.112"},
	}
	for k, v := range defaults {
		if _, exists := hosts[k]; !exists {
			hosts[k] = v
		}
	}

	for domain, ips := range preResolvedHosts {
		key := strings.TrimSpace(domain)
		if key == "" || len(ips) == 0 {
			continue
		}
		if _, exists := hosts[key]; exists {
			continue
		}
		clean := make([]string, 0, len(ips))
		for _, ip := range ips {
			s := strings.TrimSpace(ip)
			if s != "" {
				clean = append(clean, s)
			}
		}
		if len(clean) == 0 {
			continue
		}
		hosts[key] = clean
	}
}

func stripSockoptAndExtractNodes(doc map[string]any) []OutboundNode {
	rawOutbounds, _ := doc["outbounds"].([]any)
	var nodes []OutboundNode
	for i, entry := range rawOutbounds {
		ob, ok := entry.(map[string]any)
		if !ok {
			continue
		}
		if stream, ok := ob["streamSettings"].(map[string]any); ok {
			if sockopt, ok := stream["sockopt"].(map[string]any); ok {
				delete(sockopt, "interface")
				delete(sockopt, "mark")
				delete(sockopt, "tproxy")
				delete(sockopt, "bindToDevice")
				if len(sockopt) == 0 {
					delete(stream, "sockopt")
				}
			}
		}

		proto := strings.ToLower(strings.TrimSpace(asString(ob["protocol"])))
		if _, local := localOutboundProtocols[proto]; local {
			continue
		}
		addr, port := extractOutboundEndpoint(ob["settings"])
		if !isRemoteEndpoint(addr, port) {
			continue
		}
		tag := strings.TrimSpace(asString(ob["tag"]))
		if tag == "" {
			tag = fmt.Sprintf("(%d)", i)
		}
		nodes = append(nodes, OutboundNode{
			Tag:      tag,
			Protocol: proto,
			Address:  addr,
			Port:     port,
		})
	}
	return nodes
}

func isRemoteEndpoint(addr string, port int) bool {
	if addr == "" || port <= 0 || strings.EqualFold(addr, "localhost") {
		return false
	}
	if ip := net.ParseIP(addr); ip != nil && (ip.IsLoopback() || ip.IsUnspecified()) {
		return false
	}
	return true
}

func extractOutboundEndpoint(settingsRaw any) (string, int) {
	settings, _ := settingsRaw.(map[string]any)
	if settings == nil {
		return "", 0
	}
	for _, key := range []string{"vnext", "servers", "peers", "receivers"} {
		list, _ := settings[key].([]any)
		for _, item := range list {
			ep, ok := item.(map[string]any)
			if !ok {
				continue
			}
			addr := strings.TrimSpace(asString(ep["address"]))
			port := asInt(ep["port"])
			if addr != "" || port > 0 {
				return addr, port
			}
		}
	}
	return strings.TrimSpace(asString(settings["address"])), asInt(settings["port"])
}

func extractMappings(doc map[string]any) []MappingItem {
	var items []MappingItem
	if rawInbounds, ok := doc["inbounds"].([]any); ok {
		for i, entry := range rawInbounds {
			in, ok := entry.(map[string]any)
			if !ok {
				continue
			}
			proto := strings.ToLower(strings.TrimSpace(asString(in["protocol"])))
			tag := strings.TrimSpace(asString(in["tag"]))
			if tag == "" {
				tag = fmt.Sprintf("(%d)", i)
			}
			if tag == "tun-dns-in" {
				continue
			}
			listen := joinListenPort(strings.TrimSpace(asString(in["listen"])), portRawString(in["port"]))
			switch proto {
			case "dokodemo-door":
				target := ""
				if settings, ok := in["settings"].(map[string]any); ok {
					addr := strings.TrimSpace(asString(settings["address"]))
					port := asInt(settings["port"])
					if addr != "" && port > 0 {
						target = net.JoinHostPort(addr, strconv.Itoa(port))
					} else {
						target = addr
					}
				}
				items = append(items, MappingItem{
					Kind:   "mapping",
					Tag:    tag,
					Listen: listen,
					Target: target,
				})
			case "http", "socks", "mixed":
				items = append(items, MappingItem{
					Kind:   "proxy",
					Tag:    tag,
					Listen: listen,
				})
			}
		}
	}
	if rev, ok := doc["reverse"].(map[string]any); ok {
		if bridges, ok := rev["bridges"].([]any); ok {
			for _, entry := range bridges {
				b, ok := entry.(map[string]any)
				if !ok {
					continue
				}
				tag := strings.TrimSpace(asString(b["tag"]))
				if tag == "" {
					continue
				}
				items = append(items, MappingItem{
					Kind:   "reverse",
					Tag:    tag,
					Listen: strings.TrimSpace(asString(b["domain"])),
				})
			}
		}
	}
	return items
}

func dropPrivilegedInbounds(doc map[string]any) {
	rawInbounds, ok := doc["inbounds"].([]any)
	if !ok || len(rawInbounds) == 0 {
		return
	}
	kept := make([]any, 0, len(rawInbounds))
	for _, entry := range rawInbounds {
		in, ok := entry.(map[string]any)
		if !ok {
			kept = append(kept, entry)
			continue
		}
		if isPrivilegedPort(in["port"]) {
			continue
		}
		kept = append(kept, entry)
	}
	if len(kept) == 0 {
		delete(doc, "inbounds")
	} else {
		doc["inbounds"] = kept
	}
}

func isPrivilegedPort(raw any) bool {
	switch v := raw.(type) {
	case float64:
		p := int(v)
		return p > 0 && p < 1024
	case int:
		return v > 0 && v < 1024
	case int64:
		return v > 0 && v < 1024
	case string:
		s := strings.TrimSpace(v)
		if s == "" {
			return false
		}
		for _, part := range strings.Split(s, ",") {
			part = strings.TrimSpace(part)
			if a, b, ok := strings.Cut(part, "-"); ok {
				lo, err1 := strconv.Atoi(strings.TrimSpace(a))
				hi, err2 := strconv.Atoi(strings.TrimSpace(b))
				if err1 == nil && err2 == nil && lo > 0 && (lo < 1024 || hi < 1024) {
					return true
				}
				continue
			}
			if p, err := strconv.Atoi(part); err == nil && p > 0 && p < 1024 {
				return true
			}
		}
	}
	return false
}

func rewriteRemoteOutboundRules(doc map[string]any, remoteTags map[string]struct{}, selected string) {
	routing, _ := doc["routing"].(map[string]any)
	if routing == nil {
		return
	}
	rules, _ := routing["rules"].([]any)
	for _, item := range rules {
		rule, ok := item.(map[string]any)
		if !ok {
			continue
		}
		outTag := strings.TrimSpace(asString(rule["outboundTag"]))
		if _, isRemote := remoteTags[outTag]; isRemote {
			rule["outboundTag"] = selected
		}
	}
}

func removeUnconditionalTunDirectRules(doc map[string]any, tunTag, directTag string) {
	routing, _ := doc["routing"].(map[string]any)
	if routing == nil {
		return
	}
	rules, _ := routing["rules"].([]any)
	kept := make([]any, 0, len(rules))
	for _, item := range rules {
		rule, ok := item.(map[string]any)
		if !ok {
			kept = append(kept, item)
			continue
		}
		if isUnconditionalTunDirectRule(rule, tunTag, directTag) {
			continue
		}
		kept = append(kept, item)
	}
	routing["rules"] = kept
}

func isUnconditionalTunDirectRule(rule map[string]any, tunTag, directTag string) bool {
	if !ruleMatchesInboundTag(rule, tunTag) {
		return false
	}
	outTag := strings.TrimSpace(asString(rule["outboundTag"]))
	if outTag != directTag && !strings.EqualFold(outTag, "direct") && !strings.EqualFold(outTag, "freedom") {
		return false
	}
	if hasNonEmpty(rule["domain"]) || hasNonEmpty(rule["domains"]) ||
		hasNonEmpty(rule["ip"]) || hasNonEmpty(rule["port"]) ||
		hasNonEmpty(rule["sourcePort"]) || hasNonEmpty(rule["network"]) ||
		hasNonEmpty(rule["protocol"]) || hasNonEmpty(rule["source"]) ||
		hasNonEmpty(rule["user"]) || hasNonEmpty(rule["attrs"]) {
		return false
	}
	return true
}

func appendRule(doc map[string]any, rule map[string]any) {
	routing, _ := doc["routing"].(map[string]any)
	if routing == nil {
		routing = map[string]any{}
		doc["routing"] = routing
	}
	rules, _ := routing["rules"].([]any)
	rules = append(rules, rule)
	routing["rules"] = rules
}

func tunTagFromDoc(doc map[string]any) string {
	services, _ := doc["services"].(map[string]any)
	tun, _ := services["tun"].(map[string]any)
	if tun != nil {
		if tag := strings.TrimSpace(asString(tun["tag"])); tag != "" {
			return tag
		}
	}
	return "tun-in"
}

func findDirectOutboundTag(doc map[string]any) string {
	if rawOutbounds, ok := doc["outbounds"].([]any); ok {
		for _, entry := range rawOutbounds {
			ob, ok := entry.(map[string]any)
			if !ok {
				continue
			}
			proto := strings.ToLower(strings.TrimSpace(asString(ob["protocol"])))
			if proto == "freedom" || proto == "direct" {
				if tag := strings.TrimSpace(asString(ob["tag"])); tag != "" {
					return tag
				}
			}
		}
	}
	return "direct"
}

func ruleMatchesInboundTag(rule map[string]any, want string) bool {
	raw, ok := rule["inboundTag"]
	if !ok || raw == nil {
		return true
	}
	switch v := raw.(type) {
	case string:
		trimmed := strings.TrimSpace(v)
		if trimmed == "" {
			return true
		}
		for _, part := range strings.Split(trimmed, ",") {
			if strings.TrimSpace(part) == want {
				return true
			}
		}
		return false
	case []any:
		if len(v) == 0 {
			return true
		}
		for _, item := range v {
			for _, part := range strings.Split(asString(item), ",") {
				if strings.TrimSpace(part) == want {
					return true
				}
			}
		}
	}
	return false
}

func hasNonEmpty(v any) bool {
	if v == nil {
		return false
	}
	switch x := v.(type) {
	case string:
		return strings.TrimSpace(x) != ""
	case []any:
		return len(x) > 0
	case []string:
		return len(x) > 0
	case map[string]any:
		return len(x) > 0
	case float64:
		return x != 0
	case int:
		return x != 0
	default:
		return true
	}
}

func hasRemoteProxyOutbound(rawJSON string) bool {
	var doc map[string]any
	if err := json.Unmarshal([]byte(strings.TrimSpace(rawJSON)), &doc); err != nil {
		return false
	}
	return len(stripSockoptAndExtractNodes(doc)) > 0
}

func joinListenPort(listen, port string) string {
	switch {
	case listen != "" && port != "":
		return net.JoinHostPort(listen, port)
	case port != "":
		return ":" + port
	default:
		return listen
	}
}

func portRawString(raw any) string {
	switch v := raw.(type) {
	case float64:
		if v > 0 {
			return strconv.Itoa(int(v))
		}
	case int:
		if v > 0 {
			return strconv.Itoa(v)
		}
	case string:
		return strings.TrimSpace(v)
	}
	return ""
}

func asString(v any) string {
	s, _ := v.(string)
	return s
}

func asInt(v any) int {
	switch val := v.(type) {
	case float64:
		return int(val)
	case int:
		return val
	case int64:
		return int(val)
	case string:
		n, _ := strconv.Atoi(strings.TrimSpace(val))
		return n
	default:
		return 0
	}
}
