package localadmin

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/v2fly/v2ray-core/v5/app/tun/singtun"
	"github.com/v2fly/v2ray-core/v5/common"
	v2net "github.com/v2fly/v2ray-core/v5/common/net"
	v2routing "github.com/v2fly/v2ray-core/v5/features/routing"
	"github.com/v2fly/v2ray-core/v5/main/z/configmerge"
	"github.com/v2fly/v2ray-core/v5/main/z/mitmctl"
	"github.com/v2fly/v2ray-core/v5/main/z/rocket"
	"github.com/v2fly/v2ray-core/v5/main/z/rvstore"
	"github.com/v2fly/v2ray-core/v5/main/z/tunctl"
)

// FlowEntrypoint represents a selectable ingress point across all configured instances.
type FlowEntrypoint struct {
	ID             string `json:"id"`
	ServerKey      string `json:"server_key"`
	Tag            string `json:"tag"`
	Protocol       string `json:"protocol"`
	Kind           string `json:"kind"` // "tun"|"proxy"|"mapping"|"reverse"|"internal"|"other"
	Listen         string `json:"listen,omitempty"`
	FixedTarget    string `json:"fixed_target,omitempty"`
	DefaultNetwork string `json:"default_network,omitempty"` // "tcp"|"udp"
	IsTunOwner     bool   `json:"is_tun_owner"`
	Preview        bool   `json:"preview,omitempty"`
}

// FlowTraceRequest defines the input payload for POST /api/flow/trace.
type FlowTraceRequest struct {
	ServerKey  string `json:"server_key,omitempty"`
	InboundTag string `json:"inbound_tag,omitempty"`
	Target     string `json:"target,omitempty"`
	Network    string `json:"network,omitempty"`
	Port       int    `json:"port,omitempty"`
	ResolveIP  bool   `json:"resolve_ip,omitempty"`
}

// FlowTraceNode represents a single hop/stage card in the simulated flow diagram.
type FlowTraceNode struct {
	ID       string   `json:"id"`
	Stage    string   `json:"stage"`
	Title    string   `json:"title"`
	Subtitle string   `json:"subtitle,omitempty"`
	Badges   []string `json:"badges,omitempty"`
	Tone     string   `json:"tone"` // "inbound"|"bypass"|"rewrite"|"dns"|"route"|"loopback"|"mitm"|"proxy"|"direct"|"block"|"egress"
}

// FlowEvaluatedRule represents a routing rule evaluated during trace simulation.
type FlowEvaluatedRule struct {
	Index         int    `json:"index"` // 1-based
	Hop           int    `json:"hop"`
	InboundFilter string `json:"inbound_filter"`
	Condition     string `json:"condition"`
	OutboundTag   string `json:"outbound_tag"`
	Matched       bool   `json:"matched"`
	SkipReason    string `json:"skip_reason,omitempty"`
}

// FlowTraceResponse defines the JSON response for POST /api/flow/trace.
type FlowTraceResponse struct {
	ServerKey     string              `json:"server_key"`
	InboundTag    string              `json:"inbound_tag"`
	Input         string              `json:"input"`
	EffectiveHost string              `json:"effective_host"`
	EffectivePort int                 `json:"effective_port"`
	Network       string              `json:"network"`
	IsIP          bool                `json:"is_ip"`
	ResolvedIPs   []string            `json:"resolved_ips,omitempty"`
	FinalKind     string              `json:"final_kind"`
	FinalOutbound string              `json:"final_outbound,omitempty"`
	Summary       string              `json:"summary"`
	Source        string              `json:"source"`
	ElapsedUs     int64               `json:"elapsed_us"`
	Nodes         []FlowTraceNode     `json:"nodes"`
	Rules         []FlowEvaluatedRule `json:"rules,omitempty"`
}

type flowTraceRouter interface {
	TraceRoute(domainOnlyCtx, withIPsCtx v2routing.Context) (ruleIndex int, outboundTag string, matchedOnIPPass bool, err error)
}

type traceRoutingContext struct {
	inboundTag string
	targetHost string
	targetIPs  []v2net.IP
	targetPort v2net.Port
	network    v2net.Network
}

func (c *traceRoutingContext) GetInboundTag() string            { return c.inboundTag }
func (c *traceRoutingContext) GetSourceIPs() []v2net.IP         { return nil }
func (c *traceRoutingContext) GetSourcePort() v2net.Port        { return 0 }
func (c *traceRoutingContext) GetTargetIPs() []v2net.IP         { return c.targetIPs }
func (c *traceRoutingContext) GetTargetPort() v2net.Port        { return c.targetPort }
func (c *traceRoutingContext) GetTargetDomain() string          { return c.targetHost }
func (c *traceRoutingContext) GetNetwork() v2net.Network        { return c.network }
func (c *traceRoutingContext) GetProtocol() string              { return "" }
func (c *traceRoutingContext) GetUser() string                  { return "" }
func (c *traceRoutingContext) GetAttributes() map[string]string { return nil }
func (c *traceRoutingContext) GetSkipDNSResolve() bool          { return true }

type flowEntryMeta struct {
	entry          FlowEntrypoint
	followRedirect bool
	fixedHost      string
	fixedPort      int
}

type flowInstance struct {
	key               string
	rawJSON           string
	mergedJSON        string
	doc               map[string]any
	isTunOwner        bool
	hasTunService     bool
	tunTag            string
	tunIPv4           string
	domainStrategy    string
	outbounds         map[string]map[string]any
	outboundProtocols map[string]string
	outboundOrder     []string
	entries           []flowEntryMeta
}

type flowWorkspace struct {
	profile   rvstore.TunProfile
	plan      tunctl.BypassPlan
	ownerKey  string
	instances []*flowInstance
	byKey     map[string]*flowInstance
}

func (h *Handler) buildFlowWorkspace() (*flowWorkspace, error) {
	cfg, profile, _, _, err := h.loadServerConfigSource()
	if err != nil {
		return nil, err
	}
	wireAddr := ""
	if h.hooks.GetConfig != nil {
		wireAddr = h.hooks.GetConfig().ResolvedAddr()
	}

	previewProfile := profile.Clone()
	previewProfile.Use = true
	ownerKey, _ := rocket.ResolveTunOwner(previewProfile, cfg.Config)

	ws := &flowWorkspace{
		profile:  profile,
		ownerKey: ownerKey,
		byKey:    make(map[string]*flowInstance),
	}
	var mergedJSONs []string

	for _, item := range cfg.Config {
		if item == nil || strings.TrimSpace(item.Config) == "" {
			continue
		}
		isOwner := ownerKey != "" && item.Key == ownerKey
		var merged string
		if isOwner {
			merged = applyPreviewTunOwnerMerge(item.Config, previewProfile)
		} else {
			m, mErr := configmerge.ApplyTunProfileNonOwner(item.Config, previewProfile)
			if mErr != nil {
				m = item.Config
			}
			merged = m
		}
		mergedJSONs = append(mergedJSONs, merged)

		inst := &flowInstance{
			key:               item.Key,
			rawJSON:           item.Config,
			mergedJSON:        merged,
			isTunOwner:        isOwner,
			hasTunService:     tunctl.HasTUNService(merged),
			outbounds:         make(map[string]map[string]any),
			outboundProtocols: make(map[string]string),
		}
		var doc map[string]any
		if json.Unmarshal([]byte(merged), &doc) == nil {
			inst.doc = doc
			inst.outbounds, inst.outboundProtocols, inst.outboundOrder = parseDocOutbounds(doc)
			if routingMap, ok := doc["routing"].(map[string]any); ok {
				inst.domainStrategy = strings.TrimSpace(anyString(routingMap["domainStrategy"]))
			}
			if inst.hasTunService {
				inst.tunTag = docTunTag(doc)
				inst.tunIPv4 = docTunIPv4(doc)
			}
			inst.entries = extractFlowEntrypoints(inst, !profile.Use)
		}
		ws.instances = append(ws.instances, inst)
		ws.byKey[inst.key] = inst
	}

	sort.SliceStable(ws.instances, func(i, j int) bool {
		if ws.instances[i].isTunOwner != ws.instances[j].isTunOwner {
			return ws.instances[i].isTunOwner
		}
		return ws.instances[i].key < ws.instances[j].key
	})
	ws.plan = tunctl.BuildBypassPlan(previewProfile, wireAddr, mergedJSONs...)
	return ws, nil
}

func parseDocOutbounds(doc map[string]any) (map[string]map[string]any, map[string]string, []string) {
	obs := make(map[string]map[string]any)
	protos := make(map[string]string)
	var order []string
	rawObs, _ := doc["outbounds"].([]any)
	for _, item := range rawObs {
		ob, ok := item.(map[string]any)
		if !ok {
			continue
		}
		tag := strings.TrimSpace(anyString(ob["tag"]))
		proto := strings.ToLower(strings.TrimSpace(anyString(ob["protocol"])))
		if tag != "" {
			obs[tag] = ob
			protos[tag] = proto
			order = append(order, tag)
		}
	}
	return obs, protos, order
}

func extractFlowEntrypoints(inst *flowInstance, tunPreview bool) []flowEntryMeta {
	var metas []flowEntryMeta
	doc := inst.doc
	if doc == nil {
		return nil
	}

	if inst.hasTunService {
		tag := inst.tunTag
		if tag == "" {
			tag = "tun-in"
		}
		metas = append(metas, flowEntryMeta{
			entry: FlowEntrypoint{
				ID:         inst.key + "\x00" + tag,
				ServerKey:  inst.key,
				Tag:        tag,
				Protocol:   "tun",
				Kind:       "tun",
				Listen:     inst.tunIPv4,
				IsTunOwner: inst.isTunOwner,
				Preview:    inst.isTunOwner && tunPreview,
			},
		})
	}

	rawInbounds, _ := doc["inbounds"].([]any)
	for idx, item := range rawInbounds {
		inb, ok := item.(map[string]any)
		if !ok {
			continue
		}
		proto := strings.ToLower(strings.TrimSpace(anyString(inb["protocol"])))
		tag := strings.TrimSpace(anyString(inb["tag"]))
		if tag == "" {
			tag = fmt.Sprintf("%s-%d", proto, idx+1)
		}
		listenAddr := strings.TrimSpace(anyString(inb["listen"]))
		listenPort := anyInt(inb["port"])
		listen := formatListen(listenAddr, listenPort)
		settings, _ := inb["settings"].(map[string]any)

		meta := flowEntryMeta{
			entry: FlowEntrypoint{
				ID:         inst.key + "\x00" + tag,
				ServerKey:  inst.key,
				Tag:        tag,
				Protocol:   proto,
				Kind:       "other",
				Listen:     listen,
				IsTunOwner: inst.isTunOwner,
			},
		}

		switch proto {
		case "http", "socks", "mixed":
			meta.entry.Kind = "proxy"
		case "dokodemo-door":
			if tag == "tun-dns-in" {
				meta.entry.Kind = "internal"
			} else {
				meta.entry.Kind = "mapping"
			}
			followRedirect, _ := settings["followRedirect"].(bool)
			meta.followRedirect = followRedirect
			fixedAddr := strings.TrimSpace(anyString(settings["address"]))
			fixedPort := anyInt(settings["port"])
			if !followRedirect && fixedAddr != "" {
				meta.fixedHost = fixedAddr
				meta.fixedPort = fixedPort
				meta.entry.FixedTarget = formatHostPort(fixedAddr, fixedPort)
				netSpec := strings.ToLower(strings.TrimSpace(anyString(settings["network"])))
				if strings.Contains(netSpec, "udp") && !strings.Contains(netSpec, "tcp") {
					meta.entry.DefaultNetwork = "udp"
				} else {
					meta.entry.DefaultNetwork = "tcp"
				}
			}
		}
		metas = append(metas, meta)
	}

	if rev, ok := doc["reverse"].(map[string]any); ok {
		bridges, _ := rev["bridges"].([]any)
		for _, item := range bridges {
			br, ok := item.(map[string]any)
			if !ok {
				continue
			}
			tag := strings.TrimSpace(anyString(br["tag"]))
			if tag == "" {
				continue
			}
			domain := strings.TrimSpace(anyString(br["domain"]))
			metas = append(metas, flowEntryMeta{
				entry: FlowEntrypoint{
					ID:         inst.key + "\x00" + tag,
					ServerKey:  inst.key,
					Tag:        tag,
					Protocol:   "reverse-bridge",
					Kind:       "reverse",
					Listen:     domain,
					IsTunOwner: inst.isTunOwner,
				},
			})
		}
	}

	sort.SliceStable(metas, func(i, j int) bool {
		return compareEntrypoints(metas[i].entry, metas[j].entry)
	})
	return metas
}

func entrypointKindPriority(kind string) int {
	switch kind {
	case "tun":
		return 0
	case "proxy":
		return 1
	case "mapping":
		return 2
	case "reverse":
		return 3
	case "other":
		return 4
	case "internal":
		return 5
	default:
		return 6
	}
}

func compareEntrypoints(a, b FlowEntrypoint) bool {
	if a.IsTunOwner != b.IsTunOwner {
		return a.IsTunOwner
	}
	if a.ServerKey != b.ServerKey {
		return a.ServerKey < b.ServerKey
	}
	pa, pb := entrypointKindPriority(a.Kind), entrypointKindPriority(b.Kind)
	if pa != pb {
		return pa < pb
	}
	return a.Tag < b.Tag
}

// GetFlowEntrypoints lists all traceable ingress entrypoints across all configured instances.
func (h *Handler) GetFlowEntrypoints(c *gin.Context) {
	ws, err := h.buildFlowWorkspace()
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": err.Error()})
		return
	}
	items := make([]FlowEntrypoint, 0)
	for _, inst := range ws.instances {
		for _, m := range inst.entries {
			items = append(items, m.entry)
		}
	}
	sort.SliceStable(items, func(i, j int) bool {
		return compareEntrypoints(items[i], items[j])
	})
	c.JSON(http.StatusOK, gin.H{"items": items})
}

// PostFlowTrace simulates an end-to-end packet flow through a selected entrypoint.
func (h *Handler) PostFlowTrace(c *gin.Context) {
	started := time.Now()
	var req FlowTraceRequest
	if err := c.ShouldBindJSON(&req); err != nil && !errors.Is(err, io.EOF) {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	ws, err := h.buildFlowWorkspace()
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": err.Error()})
		return
	}
	if len(ws.instances) == 0 {
		c.JSON(http.StatusNotFound, gin.H{"error": "暂无可用实例配置"})
		return
	}

	inst := resolveFlowInstance(ws, strings.TrimSpace(req.ServerKey))
	if inst == nil {
		c.JSON(http.StatusNotFound, gin.H{"error": fmt.Sprintf("未找到实例 %q", req.ServerKey)})
		return
	}
	entryMeta := resolveFlowEntrypoint(inst, strings.TrimSpace(req.InboundTag))
	if entryMeta == nil {
		c.JSON(http.StatusNotFound, gin.H{"error": fmt.Sprintf("实例 %q 未找到入站 %q", inst.key, req.InboundTag)})
		return
	}

	isFixedMapping := entryMeta.entry.Protocol == "dokodemo-door" && !entryMeta.followRedirect && entryMeta.fixedHost != ""
	rawTarget := strings.TrimSpace(req.Target)
	rawNet := strings.TrimSpace(req.Network)
	if rawNet == "" && entryMeta.entry.DefaultNetwork != "" {
		rawNet = entryMeta.entry.DefaultNetwork
	}
	rawPort := req.Port

	var (
		input         string
		effectiveHost string
		effectivePort int
		network       string
		isIP          bool
	)

	if isFixedMapping {
		network = strings.ToLower(rawNet)
		if network == "" {
			network = "tcp"
		}
		if network != "tcp" && network != "udp" {
			c.JSON(http.StatusBadRequest, gin.H{"error": "network 仅支持 tcp 或 udp"})
			return
		}
		if rawTarget == "" {
			input = entryMeta.entry.FixedTarget
		} else {
			input = rawTarget
		}
		effectiveHost = entryMeta.fixedHost
		effectivePort = entryMeta.fixedPort
		if effectivePort == 0 {
			if rawPort > 0 && rawPort <= 65535 {
				effectivePort = rawPort
			} else {
				effectivePort = 443
			}
		}
		if addr, addrErr := netip.ParseAddr(effectiveHost); addrErr == nil {
			effectiveHost = addr.String()
			isIP = true
		}
	} else {
		var parseErr error
		effectiveHost, effectivePort, network, isIP, parseErr = parseRouteCheckTarget(rawTarget, rawNet, rawPort)
		if parseErr != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": parseErr.Error()})
			return
		}
		input = rawTarget
	}

	resp := FlowTraceResponse{
		ServerKey:     inst.key,
		InboundTag:    entryMeta.entry.Tag,
		Input:         input,
		EffectiveHost: effectiveHost,
		EffectivePort: effectivePort,
		Network:       network,
		IsIP:          isIP,
		Source:        "static_rules",
		Nodes:         make([]FlowTraceNode, 0, 8),
	}

	addNode := func(stage, title, subtitle string, badges []string, tone string) {
		resp.Nodes = append(resp.Nodes, FlowTraceNode{
			ID:       fmt.Sprintf("node-%d", len(resp.Nodes)+1),
			Stage:    stage,
			Title:    title,
			Subtitle: subtitle,
			Badges:   badges,
			Tone:     tone,
		})
	}

	// Node 1: inbound
	inboundSubParts := []string{inst.key, entryMeta.entry.Protocol}
	if entryMeta.entry.Listen != "" {
		inboundSubParts = append(inboundSubParts, entryMeta.entry.Listen)
	}
	inboundBadges := []string{strings.ToUpper(network)}
	if entryMeta.entry.Preview {
		inboundBadges = append(inboundBadges, "预览态")
	}
	addNode("入站", entryMeta.entry.Tag, strings.Join(inboundSubParts, " · "), inboundBadges, "inbound")

	// Node 2 (optional): fixed dokodemo-door rewrite
	if isFixedMapping {
		addNode("定点改写", formatHostPort(effectiveHost, effectivePort), "dokodemo-door 将目标固定改写为配置地址", nil, "rewrite")
	}

	bindIface := h.bindInterfaceEffective()
	if bindIface == "" {
		bindIface = "默认物理网卡"
	}

	// TUN fast-paths: BypassPlan and port 53 hijack
	if entryMeta.entry.Kind == "tun" {
		var bypassed bool
		var reason string
		if isIP {
			if addr, addrErr := netip.ParseAddr(effectiveHost); addrErr == nil && !singtun.IsFakeDNSAddr(addr) {
				bypassed, reason = matchBypassIP(addr, ws.plan, ws.profile)
			}
		} else {
			bypassed, reason = matchBypassDomain(effectiveHost, ws.plan)
		}
		if bypassed {
			addNode("TUN 绕行", reason, "命中绕行名单，跳过代理核心直接出站", nil, "bypass")
			addNode("物理出口", bindIface, formatHostPort(effectiveHost, effectivePort), nil, "egress")
			resp.FinalKind = "bypass"
			resp.Source = "bypass_plan"
			resp.Summary = fmt.Sprintf("绕过 TUN（%s），经 %s 直出", reason, bindIface)
			resp.ElapsedUs = time.Since(started).Microseconds()
			c.JSON(http.StatusOK, resp)
			return
		}
		if effectivePort == 53 {
			addNode("DNS 劫持", "DNS 端口劫持 -> dns-out", fmt.Sprintf("端口 53 (%s) 直接转交核心 DNS 处理", strings.ToUpper(network)), nil, "route")
			addNode("DNS 出站", "dns-out", "protocol: dns", nil, "dns")
			resp.FinalKind = "dns"
			resp.FinalOutbound = "dns-out"
			resp.Summary = "TUN 劫持 53 端口流量，交由 dns-out 处理"
			resp.ElapsedUs = time.Since(started).Microseconds()
			c.JSON(http.StatusOK, resp)
			return
		}
	}

	// Optional real IP resolution for domain targets
	var (
		resolvedAddrs []netip.Addr
		v2ResolvedIPs []v2net.IP
	)
	if req.ResolveIP && !isIP {
		lookupCtx, cancel := context.WithTimeout(c.Request.Context(), 1500*time.Millisecond)
		addrs, lookupErr := net.DefaultResolver.LookupNetIP(lookupCtx, "ip", effectiveHost)
		cancel()
		if lookupErr == nil {
			for _, a := range addrs {
				a = a.Unmap()
				resolvedAddrs = append(resolvedAddrs, a)
				resp.ResolvedIPs = append(resp.ResolvedIPs, a.String())
				v2ResolvedIPs = append(v2ResolvedIPs, v2net.IP(a.AsSlice()))
			}
		}
	}

	var parsedTargetAddr netip.Addr
	var targetIPSlice []v2net.IP
	if isIP {
		parsedTargetAddr, _ = netip.ParseAddr(effectiveHost)
		parsedTargetAddr = parsedTargetAddr.Unmap()
		targetIPSlice = []v2net.IP{v2net.IP(parsedTargetAddr.AsSlice())}
	}
	v2Net := v2net.Network_TCP
	if network == "udp" {
		v2Net = v2net.Network_UDP
	}

	// Live router lookup (only for non-preview TUN or non-TUN inbounds)
	var liveSrv *rocket.ServerInstance
	var liveRouter flowTraceRouter
	if h.hooks.GetRS != nil {
		if rs := h.hooks.GetRS(); rs != nil {
			if cand := rs.ServerSnapshot()[inst.key]; cand != nil && cand.V2flyServer != nil {
				if rFeat := cand.V2flyServer.GetFeature(v2routing.RouterType()); rFeat != nil {
					if tr, ok := rFeat.(flowTraceRouter); ok {
						liveSrv = cand
						liveRouter = tr
					}
				}
			}
		}
	}

	rules := docRules(inst.doc)
	visitedInbounds := make(map[string]bool)
	curInboundTag := entryMeta.entry.Tag
	usedLive := false

	mitmProfile, _ := h.store.LoadMitmProfile()
	mitmStatus := mitmctl.Default().Status()

	for hop := 1; hop <= 4; hop++ {
		if visitedInbounds[curInboundTag] {
			resp.FinalKind = "loopback"
			resp.Summary = fmt.Sprintf("检测到入站回环 %s，已停止模拟", curInboundTag)
			break
		}
		visitedInbounds[curInboundTag] = true

		allowLive := liveRouter != nil && liveSrv != nil && !(inst.tunTag != "" && curInboundTag == inst.tunTag && (!tunctl.HasTUNService(liveSrv.RawJSON) || entryMeta.entry.Preview))

		var (
			matchedIdx      = -1
			matchedTag      string
			matchedOnIPPass bool
			hopSource       = "static_rules"
		)

		if allowLive {
			var domainOnlyCtx, withIPsCtx v2routing.Context
			if isIP {
				domainOnlyCtx = &traceRoutingContext{
					inboundTag: curInboundTag,
					targetIPs:  targetIPSlice,
					targetPort: v2net.Port(effectivePort),
					network:    v2Net,
				}
			} else {
				domainOnlyCtx = &traceRoutingContext{
					inboundTag: curInboundTag,
					targetHost: effectiveHost,
					targetPort: v2net.Port(effectivePort),
					network:    v2Net,
				}
				if len(v2ResolvedIPs) > 0 {
					withIPsCtx = &traceRoutingContext{
						inboundTag: curInboundTag,
						targetHost: effectiveHost,
						targetIPs:  v2ResolvedIPs,
						targetPort: v2net.Port(effectivePort),
						network:    v2Net,
					}
				}
			}
			idx, tag, onIPPass, trErr := liveRouter.TraceRoute(domainOnlyCtx, withIPsCtx)
			hopSource = "live_router"
			usedLive = true
			if trErr == nil && strings.TrimSpace(tag) != "" {
				matchedIdx = idx
				matchedTag = strings.TrimSpace(tag)
				matchedOnIPPass = onIPPass
			} else if trErr != nil && !errors.Is(trErr, common.ErrNoClue) {
				matchedIdx = -1
				matchedTag = ""
			}
		} else {
			matchedIdx, matchedTag, matchedOnIPPass = matchStaticRouteWithIndex(rules, curInboundTag, effectiveHost, effectivePort, network, isIP, parsedTargetAddr, resolvedAddrs)
		}

		// Record evaluated rules for this hop.
		limit := len(rules)
		if matchedIdx >= 0 && matchedIdx < len(rules) {
			limit = matchedIdx + 1
		}
		for i := 0; i < limit; i++ {
			r := rules[i]
			ev := FlowEvaluatedRule{
				Index:         i + 1,
				Hop:           hop,
				InboundFilter: formatRuleInboundFilter(r),
				Condition:     formatRuleCondition(r),
				OutboundTag:   ruleTargetTag(r),
				Matched:       i == matchedIdx,
			}
			if !ev.Matched {
				ev.SkipReason = explainRuleSkip(r, curInboundTag, effectiveHost, effectivePort, network, isIP, parsedTargetAddr, resolvedAddrs, hopSource == "live_router")
			}
			resp.Rules = append(resp.Rules, ev)
		}

		outboundTag := matchedTag
		fallbackDefault := false
		if outboundTag == "" && len(inst.outboundOrder) > 0 {
			outboundTag = inst.outboundOrder[0]
			fallbackDefault = true
		}

		// On hop 1 for non-IP targets, insert DNS node before the route node.
		if hop == 1 && !isIP {
			outKind := classifyOutboundKind(outboundTag, inst.outboundProtocols)
			if entryMeta.entry.Kind == "tun" {
				tier, detail := classifyDomainDNSTier(effectiveHost, inst.doc, outKind, hopSource)
				title := "DNS 解析"
				var badges []string
				switch tier {
				case "fakedns":
					title = "FakeDNS 虚拟地址池"
					badges = append(badges, "FakeDNS")
				case "cn_dns":
					title = "国内 DNS 真实解析"
					badges = append(badges, "CN DNS")
				case "remote_dns":
					title = "境外 DNS 远端解析"
					badges = append(badges, "Remote DNS")
				}
				if len(resp.ResolvedIPs) > 0 {
					badges = append(badges, fmt.Sprintf("解析 %d IP", len(resp.ResolvedIPs)))
				}
				addNode("DNS 策略", title, detail, badges, "dns")
			} else if entryMeta.entry.Kind == "proxy" {
				strategy := inst.domainStrategy
				if strategy == "" {
					strategy = "AsIs"
				}
				var badges []string
				if matchedOnIPPass {
					badges = append(badges, "IP 二次匹配")
				}
				if len(resp.ResolvedIPs) > 0 {
					badges = append(badges, fmt.Sprintf("解析 %d IP", len(resp.ResolvedIPs)))
				}
				addNode("域名解析", "代理协议直传域名", fmt.Sprintf("由 %s 协议直接传输域名（domainStrategy=%s）", entryMeta.entry.Protocol, strategy), badges, "dns")
			}
		}

		// Emit route node.
		if fallbackDefault || (matchedIdx < 0 && matchedTag == "") {
			sub := "未命中任何路由规则"
			if outboundTag != "" {
				sub = fmt.Sprintf("未命中规则，回落首出站 %s", outboundTag)
			}
			var badges []string
			if hop > 1 {
				badges = append(badges, fmt.Sprintf("第 %d 跳", hop))
			}
			addNode("默认兜底", "首出站默认路由", sub, badges, "route")
		} else {
			title := fmt.Sprintf("规则 #%d", matchedIdx+1)
			sub := ""
			if matchedIdx >= 0 && matchedIdx < len(rules) {
				sub = formatRuleCondition(rules[matchedIdx])
			} else {
				title = "运行态路由命中"
				sub = fmt.Sprintf("目标出站 %s", outboundTag)
			}
			var badges []string
			if hop > 1 {
				badges = append(badges, fmt.Sprintf("第 %d 跳", hop))
			}
			if matchedOnIPPass {
				badges = append(badges, "IP 二次匹配")
			}
			addNode("路由命中", title, sub, badges, "route")
		}

		ob := inst.outbounds[outboundTag]
		proto := inst.outboundProtocols[outboundTag]
		if proto == "loopback" {
			nextInbound := loopbackInboundTag(ob)
			addNode("内部回环", fmt.Sprintf("%s → %s", outboundTag, nextInbound), "loopback 出站将流量送回目标入站再次路由", nil, "loopback")
			if nextInbound == "" || visitedInbounds[nextInbound] || hop == 4 {
				resp.FinalKind = "loopback"
				resp.FinalOutbound = outboundTag
				resp.Summary = fmt.Sprintf("经 %s 回环至 %s（已达上限或检测成环）", outboundTag, nextInbound)
				break
			}
			curInboundTag = nextInbound
			continue
		}

		// MITM egress tap check
		if mitmStatus.Running && network == "tcp" && matchesMitmOutboundTap(outboundTag, effectiveHost, mitmProfile) {
			addNode("抓包拦截", "MITM 抓包台", "已挂载出口 "+outboundTag, []string{"TLS/HTTP"}, "mitm")
		}

		// Chain proxySettings.tag (up to 3 hops, cycle-guarded)
		visitedOutbounds := map[string]bool{}
		termTag := outboundTag
		for depth := 0; depth < 3; depth++ {
			visitedOutbounds[termTag] = true
			curOb := inst.outbounds[termTag]
			curProto := inst.outboundProtocols[termTag]
			nextTag := proxySettingsTag(curOb)
			if nextTag == "" || visitedOutbounds[nextTag] {
				break
			}
			addNode("前置代理", termTag, describeOutbound(curOb, curProto), []string{"链式 → " + nextTag}, classifyOutboundKind(termTag, inst.outboundProtocols))
			termTag = nextTag
		}

		termOb := inst.outbounds[termTag]
		termProto := inst.outboundProtocols[termTag]
		finalKind := classifyOutboundKind(termTag, inst.outboundProtocols)
		outStage := "代理出站"
		switch finalKind {
		case "block":
			outStage = "拦截出站"
		case "dns":
			outStage = "DNS 出站"
		case "direct":
			outStage = "直连出站"
		}
		outSub, isLocalRedirect := describeOutboundWithRedirect(termOb, termProto)
		addNode(outStage, termTag, outSub, nil, finalKind)

		if (finalKind == "proxy" || finalKind == "direct") && !isLocalRedirect {
			addNode("物理出口", bindIface, formatHostPort(effectiveHost, effectivePort), nil, "egress")
		}

		resp.FinalKind = finalKind
		resp.FinalOutbound = termTag
		resp.Summary = buildFlowSummary(resp, entryMeta.entry.Kind == "tun", ws.plan.TrueResolveDomains)
		break
	}

	if usedLive {
		resp.Source = "live_router"
	} else {
		resp.Source = "static_rules"
	}
	resp.ElapsedUs = time.Since(started).Microseconds()
	c.JSON(http.StatusOK, resp)
}

func resolveFlowInstance(ws *flowWorkspace, key string) *flowInstance {
	if key == "" {
		return ws.instances[0]
	}
	return ws.byKey[key]
}

func resolveFlowEntrypoint(inst *flowInstance, tag string) *flowEntryMeta {
	if len(inst.entries) == 0 {
		return nil
	}
	if tag == "" {
		if inst.hasTunService {
			for i := range inst.entries {
				if inst.entries[i].entry.Kind == "tun" {
					return &inst.entries[i]
				}
			}
		}
		return &inst.entries[0]
	}
	for i := range inst.entries {
		if inst.entries[i].entry.Tag == tag {
			return &inst.entries[i]
		}
	}
	return nil
}

func matchStaticRouteWithIndex(
	rules []map[string]any,
	inboundTag, host string,
	port int,
	network string,
	isIP bool,
	parsedAddr netip.Addr,
	resolvedAddrs []netip.Addr,
) (ruleIdx int, outboundTag string, matchedOnIPPass bool) {
	// Pass 1: domain / exact IP rules.
	for i, r := range rules {
		if !topoRuleMatchesInbound(r, inboundTag) {
			continue
		}
		if !ruleMatchesNetwork(r, network) || !ruleMatchesPort(r, port) {
			continue
		}
		domains := ruleDomains(r)
		ips := anyStringSlice(r["ip"])
		if len(domains) > 0 && (isIP || !matchAnyDomainToken(host, domains)) {
			continue
		}
		if len(ips) > 0 {
			if !isIP || !matchAnyIPToken(parsedAddr, ips) {
				continue
			}
		}
		if tag := ruleTargetTag(r); tag != "" {
			return i, tag, false
		}
	}

	// Pass 2: if caller supplied resolved IPs for a domain, check IP rules.
	if !isIP && len(resolvedAddrs) > 0 {
		for i, r := range rules {
			if !topoRuleMatchesInbound(r, inboundTag) {
				continue
			}
			if !ruleMatchesNetwork(r, network) || !ruleMatchesPort(r, port) {
				continue
			}
			if len(ruleDomains(r)) > 0 {
				continue
			}
			ips := anyStringSlice(r["ip"])
			if len(ips) == 0 {
				continue
			}
			for _, addr := range resolvedAddrs {
				if matchAnyIPToken(addr, ips) {
					if tag := ruleTargetTag(r); tag != "" {
						return i, tag, true
					}
				}
			}
		}
	}
	return -1, "", false
}

func ruleMatchesNetwork(r map[string]any, network string) bool {
	netSpec := strings.ToLower(strings.TrimSpace(anyString(r["network"])))
	if netSpec == "" {
		return true
	}
	for _, part := range strings.Split(netSpec, ",") {
		if strings.TrimSpace(part) == network {
			return true
		}
	}
	return false
}

func ruleMatchesPort(r map[string]any, port int) bool {
	portSpec := strings.TrimSpace(anyString(r["port"]))
	if portSpec == "" {
		return true
	}
	return portSpecMatches(portSpec, port)
}

func explainRuleSkip(
	r map[string]any,
	inboundTag, host string,
	port int,
	network string,
	isIP bool,
	parsedAddr netip.Addr,
	resolvedAddrs []netip.Addr,
	isLive bool,
) string {
	if !topoRuleMatchesInbound(r, inboundTag) {
		return "入站不匹配"
	}
	if !ruleMatchesNetwork(r, network) || !ruleMatchesPort(r, port) {
		return "协议/端口不匹配"
	}
	domains := ruleDomains(r)
	ips := anyStringSlice(r["ip"])
	if len(domains) > 0 {
		if isIP {
			return "域名/IP 条件未命中"
		}
		if hasDynamicGeoToken(domains, "geosite:") && isLive {
			return "geosite 条件未在运行态命中"
		}
		if !matchAnyDomainToken(host, domains) {
			return "域名/IP 条件未命中"
		}
	}
	if len(ips) > 0 {
		if hasDynamicGeoToken(ips, "geoip:") && isLive {
			return "geoip 条件未在运行态命中"
		}
		matched := false
		if isIP && matchAnyIPToken(parsedAddr, ips) {
			matched = true
		}
		if !isIP {
			for _, a := range resolvedAddrs {
				if matchAnyIPToken(a, ips) {
					matched = true
					break
				}
			}
		}
		if !matched {
			return "域名/IP 条件未命中"
		}
	}
	if isLive {
		return "运行态条件未命中"
	}
	return "条件未命中"
}

func hasDynamicGeoToken(tokens []string, prefix string) bool {
	for _, t := range tokens {
		if strings.HasPrefix(strings.ToLower(strings.TrimSpace(t)), prefix) {
			return true
		}
	}
	return false
}

func formatRuleInboundFilter(r map[string]any) string {
	tags := anyStringSlice(r["inboundTag"])
	if len(tags) == 0 {
		return "全部入站"
	}
	return strings.Join(tags, ", ")
}

func formatRuleCondition(r map[string]any) string {
	var parts []string
	if netSpec := strings.TrimSpace(anyString(r["network"])); netSpec != "" {
		parts = append(parts, "network="+netSpec)
	}
	if portSpec := strings.TrimSpace(anyString(r["port"])); portSpec != "" {
		parts = append(parts, "port="+portSpec)
	}
	if domains := ruleDomains(r); len(domains) > 0 {
		parts = append(parts, "domain="+summarizeTokens(domains, 3))
	}
	if ips := anyStringSlice(r["ip"]); len(ips) > 0 {
		parts = append(parts, "ip="+summarizeTokens(ips, 3))
	}
	if protos := anyStringSlice(r["protocol"]); len(protos) > 0 {
		parts = append(parts, "protocol="+summarizeTokens(protos, 3))
	}
	if len(parts) == 0 {
		return "全量匹配"
	}
	return strings.Join(parts, " · ")
}

func summarizeTokens(tokens []string, maxShow int) string {
	if len(tokens) <= maxShow {
		return strings.Join(tokens, ", ")
	}
	return fmt.Sprintf("%s 等 %d 项", strings.Join(tokens[:maxShow], ", "), len(tokens))
}

func loopbackInboundTag(ob map[string]any) string {
	if ob == nil {
		return ""
	}
	settings, _ := ob["settings"].(map[string]any)
	return strings.TrimSpace(anyString(settings["inboundTag"]))
}

func proxySettingsTag(ob map[string]any) string {
	if ob == nil {
		return ""
	}
	ps, _ := ob["proxySettings"].(map[string]any)
	return strings.TrimSpace(anyString(ps["tag"]))
}

func describeOutbound(ob map[string]any, proto string) string {
	sub, _ := describeOutboundWithRedirect(ob, proto)
	return sub
}

func describeOutboundWithRedirect(ob map[string]any, proto string) (string, bool) {
	if proto == "" {
		return "未知出站", false
	}
	if ob == nil {
		return proto, false
	}
	settings, _ := ob["settings"].(map[string]any)
	if proto == "freedom" {
		if redirect := strings.TrimSpace(anyString(settings["redirect"])); redirect != "" {
			return "freedom · redirect → " + redirect, true
		}
		return "freedom · 直连出站", false
	}
	if proto == "blackhole" {
		return "blackhole · 丢弃流量", false
	}
	if proto == "dns" {
		return "dns · 核心解析", false
	}
	parts := []string{proto}
	if ep := extractOutboundEndpoint(settings); ep != "" {
		parts = append(parts, ep)
	}
	if stream, ok := ob["streamSettings"].(map[string]any); ok {
		netType := strings.TrimSpace(anyString(stream["network"]))
		sec := strings.TrimSpace(anyString(stream["security"]))
		var tr []string
		if netType != "" {
			tr = append(tr, netType)
		}
		if sec != "" && sec != "none" {
			tr = append(tr, sec)
		}
		if len(tr) > 0 {
			parts = append(parts, strings.Join(tr, "/"))
		}
	}
	return strings.Join(parts, " · "), false
}

func extractOutboundEndpoint(settings map[string]any) string {
	if settings == nil {
		return ""
	}
	if vnext, ok := settings["vnext"].([]any); ok && len(vnext) > 0 {
		if first, ok := vnext[0].(map[string]any); ok {
			return formatHostPort(anyString(first["address"]), anyInt(first["port"]))
		}
	}
	if servers, ok := settings["servers"].([]any); ok && len(servers) > 0 {
		if first, ok := servers[0].(map[string]any); ok {
			return formatHostPort(anyString(first["address"]), anyInt(first["port"]))
		}
	}
	if peers, ok := settings["peers"].([]any); ok && len(peers) > 0 {
		if first, ok := peers[0].(map[string]any); ok {
			return strings.TrimSpace(anyString(first["endpoint"]))
		}
	}
	if addr := strings.TrimSpace(anyString(settings["address"])); addr != "" {
		return formatHostPort(addr, anyInt(settings["port"]))
	}
	return ""
}

func matchesMitmOutboundTap(outboundTag, host string, profile rvstore.MitmProfile) bool {
	matchedTag := false
	for _, t := range profile.OutboundTags {
		if strings.EqualFold(strings.TrimSpace(t), strings.TrimSpace(outboundTag)) {
			matchedTag = true
			break
		}
	}
	if !matchedTag {
		return false
	}
	return mitmctl.ShouldInterceptHost(host, profile)
}

func buildFlowSummary(resp FlowTraceResponse, isTun bool, trueResolveDomains []string) string {
	switch resp.FinalKind {
	case "block":
		if resp.Network == "udp" && resp.EffectivePort == 443 {
			return fmt.Sprintf("UDP/443 QUIC 被拦截（%s），客户端将自动回退 TCP", resp.FinalOutbound)
		}
		return fmt.Sprintf("目标被拦截（%s）", resp.FinalOutbound)
	case "dns":
		return fmt.Sprintf("DNS 请求转交 %s 处理", resp.FinalOutbound)
	case "direct":
		if isTun && !resp.IsIP && isTrueResolveDomain(resp.EffectiveHost, trueResolveDomains) {
			return fmt.Sprintf("国内 DNS 真解析并将目标 IP 动态写入系统绕行，经 %s 直出", resp.FinalOutbound)
		}
		return fmt.Sprintf("经 %s 直连发出", resp.FinalOutbound)
	case "proxy":
		return fmt.Sprintf("经代理出站 %s 转发", resp.FinalOutbound)
	default:
		return "已完成流向推演"
	}
}

func formatListen(host string, port int) string {
	host = strings.TrimSpace(host)
	if host == "" && port <= 0 {
		return ""
	}
	if port <= 0 {
		return host
	}
	if host == "" {
		return fmt.Sprintf(":%d", port)
	}
	return formatHostPort(host, port)
}

func formatHostPort(host string, port int) string {
	host = strings.TrimSpace(host)
	if host == "" {
		return ""
	}
	if port <= 0 {
		return host
	}
	return net.JoinHostPort(host, strconv.Itoa(port))
}

func anyInt(v any) int {
	switch x := v.(type) {
	case int:
		return x
	case int64:
		return int(x)
	case float64:
		return int(x)
	case string:
		p, err := strconv.Atoi(strings.TrimSpace(x))
		if err == nil {
			return p
		}
	}
	return 0
}
