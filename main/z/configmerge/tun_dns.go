package configmerge

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"runtime"
	"strings"

	"github.com/v2fly/v2ray-core/v5/app/tun/singtun"
	"github.com/v2fly/v2ray-core/v5/main/z/rvstore"
)

const (
	tunDNSOutboundTag = "dns-out"
	tunDNSInboundTag  = "tun-dns-in"
	tunCNDNSTag       = "tun-dns-cn"
	tunRemoteDNSTag   = "tun-dns-remote"
	tunDockerDNSTag   = "tun-dns-docker"
	dockerDNSAddr     = "tcp+local://127.0.0.11:53"
)

// lookupDockerInternalDNS Docker 内置 DNS。测试可替换。
var lookupDockerInternalDNS = dockerInternalDNSAddr

// ApplyTunOwnerDNSPolicy 为 TUN 拥有者注入 FakeDNS、国内真实解析与 UDP/53→dns 出站路由（对齐 sing-box TUN DNS）。
// profile 中 cn_dns / remote_dns / fakedns_domains 可空（用默认）。
func ApplyTunOwnerDNSPolicy(raw string, profile rvstore.TunProfile) (string, error) {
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
	ensureDNSOutbound(doc)
	ensureTunOwnerDNS(doc, profile)
	if !singtun.HasFileDescriptorProvider() {
		ensureTunDNSInbound(doc)
		ensureTunDNSForwardRule(doc)
	}
	catchAllProxyTag := tunCatchAllProxyTag(doc, tunTag)
	whitelistMode := catchAllProxyTag != ""
	explicitRemote := strings.TrimSpace(profile.RemoteDNS) != ""
	if whitelistMode || explicitRemote {
		proxyTag := catchAllProxyTag
		if proxyTag == "" {
			proxyTag = preferTUNProxyOutboundTag(doc)
		}
		if proxyTag != "" && !strings.Contains(strings.ToLower(profile.EffectiveRemoteResolver()), "+local://") {
			ensureTunRemoteDNSProxyRule(doc, proxyTag)
		}
	}
	ensureTunDNSRule(doc, tunTag)
	ensureTunNTPDirectRule(doc, tunTag)
	ensureExtraBypassDirectRule(doc, tunTag, extraBypassDomains(profile.ExtraBypassHosts))
	ensureRoutingDomainStrategy(doc)
	_ = tunIPv4FromDoc(tun)
	return marshalDoc(doc)
}

func ensureTunOwnerDNS(doc map[string]interface{}, profile rvstore.TunProfile) {
	dns, _ := doc["dns"].(map[string]interface{})
	if dns == nil {
		dns = map[string]interface{}{}
		doc["dns"] = dns
	}
	ensureFakeDNSPool(dns)
	services, _ := doc["services"].(map[string]interface{})
	tun, _ := services["tun"].(map[string]interface{})
	tunTag := tunInboundTag(tun)

	catchAllProxyTag := tunCatchAllProxyTag(doc, tunTag)
	whitelistMode := catchAllProxyTag != ""
	explicitRemote := strings.TrimSpace(profile.RemoteDNS) != ""

	cnResolvers := profile.EffectiveCNResolvers()
	var fakeDomains []string
	if len(profile.FakeDNSDomains) > 0 {
		fakeDomains = profile.EffectiveFakeDNSDomains()
	} else if proxyDomains := tunProxyRuleDomains(doc, tunTag); len(proxyDomains) > 0 {
		fakeDomains = proxyDomains
	} else {
		fakeDomains = profile.EffectiveFakeDNSDomains()
	}
	fakeDomainList := make([]interface{}, 0, len(fakeDomains))
	for _, d := range fakeDomains {
		fakeDomainList = append(fakeDomainList, d)
	}
	// 模式 A：CN/绕行/TUN 直连域名优先由国内 DNS 真解析；代理规则域名进 FakeDNS；
	// 其余非代理域名：Docker 内置 DNS 存在时交其兜底，否则由国内 DNS 兜底直连；若显式配置 remote_dns，仅为其匹配域名增配境外解析。
	// 白名单模式（tun-in catch-all 代理）：CN DNS 加 skipFallback，由 tun-dns-remote 经代理兜底解析未知海外域名。
	cnDomains := []interface{}{"geosite:cn"}
	for _, h := range rvstore.DefaultTrueResolveBypassHosts() {
		cnDomains = append(cnDomains, "full:"+h, "domain:"+h)
	}
	for _, h := range extraBypassDomains(profile.ExtraBypassHosts) {
		cnDomains = append(cnDomains, "full:"+h, "domain:"+h)
	}
	for _, h := range tunDirectRuleDomains(doc, tunTag) {
		lower := strings.ToLower(h)
		if strings.HasPrefix(lower, "geosite:") || strings.HasPrefix(lower, "full:") || strings.HasPrefix(lower, "domain:") {
			cnDomains = append(cnDomains, h)
		} else {
			cnDomains = append(cnDomains, "full:"+h, "domain:"+h)
		}
	}
	dockerDNS := lookupDockerInternalDNS()
	servers := make([]interface{}, 0, len(cnResolvers)+3)
	for i, addr := range cnResolvers {
		item := map[string]interface{}{
			"address": addr,
			"domains": cnDomains,
		}
		if dockerDNS != "" || whitelistMode {
			item["skipFallback"] = true
		}
		if i == 0 {
			item["tag"] = tunCNDNSTag
		} else {
			item["tag"] = fmt.Sprintf("%s-%d", tunCNDNSTag, i)
		}
		servers = append(servers, item)
	}
	servers = append(servers, map[string]interface{}{
		"address":      "fakedns",
		"domains":      fakeDomainList,
		"skipFallback": true,
	})
	remoteAddr := profile.EffectiveRemoteResolver()
	if whitelistMode {
		servers = append(servers, map[string]interface{}{
			"address": remoteAddr,
			"tag":     tunRemoteDNSTag,
		})
	} else if explicitRemote {
		servers = append(servers, map[string]interface{}{
			"address":      remoteAddr,
			"tag":          tunRemoteDNSTag,
			"domains":      fakeDomainList,
			"skipFallback": true,
		})
	}
	if dockerDNS != "" {
		servers = append(servers, map[string]interface{}{
			"address": dockerDNS,
			"tag":     tunDockerDNSTag,
		})
	}
	dns["servers"] = servers
	if asString(dns["queryStrategy"]) == "" {
		dns["queryStrategy"] = "UseIPv4"
	}
}

func preferTUNProxyOutboundTag(doc map[string]interface{}) string {
	services, _ := doc["services"].(map[string]interface{})
	if tun, _ := services["tun"].(map[string]interface{}); tun != nil {
		if tag := tunCatchAllProxyTag(doc, tunInboundTag(tun)); tag != "" {
			return tag
		}
	}
	// 优先用 geosite:gfw / google 规则上的出站，避免 firstProxy 误选到 reverse 等无关 outbound。
	routing, _ := doc["routing"].(map[string]interface{})
	rules, _ := routing["rules"].([]interface{})
	for _, item := range rules {
		rule, ok := item.(map[string]interface{})
		if !ok {
			continue
		}
		tag := strings.TrimSpace(asString(rule["outboundTag"]))
		if tag == "" || tag == "direct" || tag == "freedom" || tag == "blackhole" || tag == "dns-out" {
			continue
		}
		if ruleHasDomainMarker(rule, "geosite:gfw") || ruleHasDomainMarker(rule, "geosite:google") || ruleHasDomainMarker(rule, "geosite:youtube") {
			return tag
		}
	}
	return firstProxyOutboundTag(doc)
}

func ruleHasDomainMarker(rule map[string]interface{}, want string) bool {
	for _, key := range []string{"domain", "domains"} {
		raw, ok := rule[key]
		if !ok {
			continue
		}
		switch v := raw.(type) {
		case string:
			if v == want {
				return true
			}
		case []interface{}:
			for _, x := range v {
				if asString(x) == want {
					return true
				}
			}
		}
	}
	return false
}

func firstProxyOutboundTag(doc map[string]interface{}) string {
	obRaw, ok := doc["outbounds"].([]interface{})
	if !ok {
		return ""
	}
	for _, item := range obRaw {
		ob, ok := item.(map[string]interface{})
		if !ok {
			continue
		}
		protocol := strings.ToLower(strings.TrimSpace(asString(ob["protocol"])))
		switch protocol {
		case "", "freedom", "direct", "blackhole", "block", "dns", "tun":
			continue
		}
		if tag := strings.TrimSpace(asString(ob["tag"])); tag != "" {
			return tag
		}
	}
	return ""
}

func ensureFakeDNSPool(dns map[string]interface{}) {
	if hasFakeDNSPool(dns) {
		return
	}
	dns["fakedns"] = []interface{}{
		map[string]interface{}{
			"ipPool":   singtun.DefaultFakeDNSPool,
			"poolSize": singtun.DefaultFakeDNSLRU,
		},
	}
}

func hasFakeDNSPool(dns map[string]interface{}) bool {
	raw, ok := dns["fakedns"]
	if !ok || raw == nil {
		return false
	}
	switch v := raw.(type) {
	case []interface{}:
		return len(v) > 0
	case map[string]interface{}:
		return true
	default:
		return false
	}
}

func ensureDNSOutbound(doc map[string]interface{}) {
	if hasOutboundTag(doc, tunDNSOutboundTag) {
		return
	}
	obRaw, _ := doc["outbounds"].([]interface{})
	obRaw = append(obRaw, map[string]interface{}{
		"protocol": "dns",
		"tag":      tunDNSOutboundTag,
		"settings": map[string]interface{}{},
	})
	doc["outbounds"] = obRaw
}

func ensureTunDNSInbound(doc map[string]interface{}) {
	port := singtun.TunDNSForwardPort
	if runtime.GOOS == "windows" || (runtime.GOOS == "linux" && os.Geteuid() == 0) {
		// Windows/Linux：系统 DNS=127.0.0.1，本机 :53 dokodemo 进 dns-out。
		// Darwin 用 Helper :53→53535，dokodemo 仍在 53535。
		port = 53
	}
	inRaw, _ := doc["inbounds"].([]interface{})
	for i, item := range inRaw {
		in, ok := item.(map[string]interface{})
		if !ok {
			continue
		}
		if asString(in["tag"]) != tunDNSInboundTag {
			continue
		}
		in["listen"] = "127.0.0.1"
		in["port"] = port
		inRaw[i] = in
		doc["inbounds"] = inRaw
		return
	}
	inRaw = append(inRaw, map[string]interface{}{
		"listen":   "127.0.0.1",
		"port":     port,
		"protocol": "dokodemo-door",
		"tag":      tunDNSInboundTag,
		"settings": map[string]interface{}{
			"network": "tcp,udp",
			"address": "8.8.8.8",
			"port":    53,
		},
	})
	doc["inbounds"] = inRaw
}

func ensureTunDNSForwardRule(doc map[string]interface{}) {
	ensureInboundOutboundRule(doc, tunDNSInboundTag, tunDNSOutboundTag)
}

func ensureTunRemoteDNSProxyRule(doc map[string]interface{}, proxyTag string) {
	ensureInboundOutboundRule(doc, tunRemoteDNSTag, proxyTag)
}

func ensureInboundOutboundRule(doc map[string]interface{}, inboundTag, outboundTag string) {
	routing, _ := doc["routing"].(map[string]interface{})
	if routing == nil {
		routing = map[string]interface{}{}
		doc["routing"] = routing
	}
	rules, _ := routing["rules"].([]interface{})
	if hasInboundOutboundRule(rules, inboundTag, outboundTag) {
		return
	}
	rules = append([]interface{}{map[string]interface{}{
		"type":        "field",
		"inboundTag":  []interface{}{inboundTag},
		"outboundTag": outboundTag,
	}}, rules...)
	routing["rules"] = rules
}

func hasInboundOutboundRule(rules []interface{}, inboundTag, wantOutbound string) bool {
	for _, item := range rules {
		rule, ok := item.(map[string]interface{})
		if !ok {
			continue
		}
		if asString(rule["outboundTag"]) != wantOutbound {
			continue
		}
		if ruleMatchesInbound(rule, inboundTag) && rule["inboundTag"] != nil {
			return true
		}
	}
	return false
}

func extraBypassDomains(hosts []string) []string {
	var out []string
	for _, h := range hosts {
		h = strings.TrimSpace(h)
		if h == "" || strings.Contains(h, "/") || net.ParseIP(h) != nil {
			continue
		}
		out = append(out, h)
	}
	return out
}

func ensureExtraBypassDirectRule(doc map[string]interface{}, tunTag string, domains []string) {
	if tunTag == "" || len(domains) == 0 {
		return
	}
	directTag := firstDirectOutboundTag(doc)
	if directTag == "" {
		directTag = "direct"
	}
	routing, _ := doc["routing"].(map[string]interface{})
	if routing == nil {
		routing = map[string]interface{}{}
		doc["routing"] = routing
	}
	rules, _ := routing["rules"].([]interface{})
	missing := missingExtraBypassDomains(rules, tunTag, directTag, domains)
	if len(missing) == 0 {
		return
	}
	match := make([]interface{}, 0, len(missing))
	for _, d := range missing {
		match = append(match, "domain:"+d)
	}
	rules = append([]interface{}{map[string]interface{}{
		"type":        "field",
		"inboundTag":  []interface{}{tunTag},
		"domain":      match,
		"outboundTag": directTag,
	}}, rules...)
	routing["rules"] = rules
}

func missingExtraBypassDomains(rules []interface{}, tunTag, directTag string, domains []string) []string {
	have := map[string]struct{}{}
	for _, item := range rules {
		rule, ok := item.(map[string]interface{})
		if !ok || !ruleMatchesInbound(rule, tunTag) || asString(rule["outboundTag"]) != directTag {
			continue
		}
		raw, _ := rule["domain"].([]interface{})
		for _, x := range raw {
			s := asString(x)
			if strings.HasPrefix(s, "domain:") {
				have[strings.TrimPrefix(s, "domain:")] = struct{}{}
			}
			if strings.HasPrefix(s, "full:") {
				have[strings.TrimPrefix(s, "full:")] = struct{}{}
			}
		}
	}
	var missing []string
	for _, d := range domains {
		if _, ok := have[d]; ok {
			continue
		}
		missing = append(missing, d)
	}
	return missing
}

func ensureTunNTPDirectRule(doc map[string]interface{}, tunTag string) {
	directTag := firstDirectOutboundTag(doc)
	if directTag == "" {
		directTag = "direct"
	}
	routing, _ := doc["routing"].(map[string]interface{})
	if routing == nil {
		routing = map[string]interface{}{}
		doc["routing"] = routing
	}
	rules, _ := routing["rules"].([]interface{})
	if hasTunNTPDirectRule(rules, tunTag, directTag) {
		return
	}
	rules = append([]interface{}{map[string]interface{}{
		"type":        "field",
		"inboundTag":  []interface{}{tunTag},
		"network":     "udp",
		"port":        "123",
		"outboundTag": directTag,
	}}, rules...)
	routing["rules"] = rules
}

func hasTunNTPDirectRule(rules []interface{}, tunTag, directTag string) bool {
	for _, item := range rules {
		rule, ok := item.(map[string]interface{})
		if !ok {
			continue
		}
		if !ruleMatchesInbound(rule, tunTag) {
			continue
		}
		if portAsString(rule["port"]) != "123" {
			continue
		}
		if asString(rule["outboundTag"]) == directTag {
			return true
		}
	}
	return false
}

func ensureTunDNSRule(doc map[string]interface{}, tunTag string) {
	routing, _ := doc["routing"].(map[string]interface{})
	if routing == nil {
		routing = map[string]interface{}{}
		doc["routing"] = routing
	}
	rules, _ := routing["rules"].([]interface{})
	if hasTunDNSRule(rules, tunTag) {
		return
	}
	rules = append([]interface{}{map[string]interface{}{
		"type":        "field",
		"inboundTag":  []interface{}{tunTag},
		"port":        "53",
		"outboundTag": tunDNSOutboundTag,
	}}, rules...)
	routing["rules"] = rules
}

func hasTunDNSRule(rules []interface{}, tunTag string) bool {
	for _, item := range rules {
		rule, ok := item.(map[string]interface{})
		if !ok {
			continue
		}
		if !ruleMatchesInbound(rule, tunTag) {
			continue
		}
		if portAsString(rule["port"]) != "53" {
			continue
		}
		if asString(rule["outboundTag"]) == tunDNSOutboundTag {
			return true
		}
	}
	return false
}

func ensureRoutingDomainStrategy(doc map[string]interface{}) {
	routing, _ := doc["routing"].(map[string]interface{})
	if routing == nil {
		routing = map[string]interface{}{}
		doc["routing"] = routing
	}
	ds := strings.TrimSpace(asString(routing["domainStrategy"]))
	if ds == "" || strings.EqualFold(ds, "AsIs") {
		routing["domainStrategy"] = "IPIfNonMatch"
	}
}

func dockerInternalDNSAddr() string {
	if runtime.GOOS != "linux" {
		return ""
	}
	return dockerInternalDNSAddrFrom("/etc/resolv.conf.rocket-bak", "/etc/resolv.conf")
}

// dockerInternalDNSAddrFrom 检测容器内置 DNS（127.0.0.11）。
// 若备份文件存在（表示当前 resolv.conf 已被 Rocket 接管写入 127.0.0.11），只以备份为准，绝不继续读 resolvPath。
func dockerInternalDNSAddrFrom(bakPath, resolvPath string) string {
	if f, err := os.Open(bakPath); err == nil {
		has := resolvHasNameserver(f, "127.0.0.11")
		_ = f.Close()
		if has {
			return dockerDNSAddr
		}
		return ""
	}
	if f, err := os.Open(resolvPath); err == nil {
		has := resolvHasNameserver(f, "127.0.0.11")
		_ = f.Close()
		if has {
			return dockerDNSAddr
		}
	}
	return ""
}

func resolvHasNameserver(r io.Reader, ip string) bool {
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) >= 2 && fields[0] == "nameserver" && fields[1] == ip {
			return true
		}
	}
	return false
}

func tunIPv4FromDoc(tun map[string]interface{}) string {
	ips, _ := tun["ips"].([]interface{})
	for _, item := range ips {
		entry, ok := item.(map[string]interface{})
		if !ok {
			continue
		}
		ipRaw, ok := entry["ip"].([]interface{})
		if !ok || len(ipRaw) < 4 {
			continue
		}
		octets := make([]int, 4)
		for i := 0; i < 4; i++ {
			switch v := ipRaw[i].(type) {
			case float64:
				octets[i] = int(v)
			case int:
				octets[i] = v
			default:
				return singtun.DefaultTunIPv4
			}
		}
		return fmt.Sprintf("%d.%d.%d.%d", octets[0], octets[1], octets[2], octets[3])
	}
	return singtun.DefaultTunIPv4
}
