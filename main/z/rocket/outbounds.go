package rocket

import (
	"encoding/json"
	"net"
	"sort"
	"strconv"
	"strings"

	v2outbound "github.com/v2fly/v2ray-core/v5/features/outbound"
)

type trafficStatsProvider interface {
	TrafficStats() (upBytes, downBytes uint64, activeConns int32)
}

var localOutboundProtocols = map[string]struct{}{
	"freedom":   {},
	"blackhole": {},
	"dns":       {},
	"loopback":  {},
}

// OutboundSnapshot 运行配置里的出站（不含账号）。Remote 表示有可探测的远端地址。
type OutboundSnapshot struct {
	ServerKey     string `json:"server_key"`
	Tag           string `json:"tag"`
	Protocol      string `json:"protocol"`
	Address       string `json:"address,omitempty"`
	Port          int    `json:"port,omitempty"`
	Network       string `json:"network,omitempty"`
	Security      string `json:"security,omitempty"`
	Remote        bool   `json:"remote"`
	UploadBytes   uint64 `json:"upload_bytes"`
	DownloadBytes uint64 `json:"download_bytes"`
	ActiveConns   int    `json:"active_conns"`
	IsRedirect    bool   `json:"-"`
}

type outboundJSON struct {
	Tag      string          `json:"tag"`
	Protocol string          `json:"protocol"`
	Settings json.RawMessage `json:"settings"`
	Stream   *streamJSON     `json:"streamSettings"`
}

type streamJSON struct {
	Network  string `json:"network"`
	Security string `json:"security"`
}

type outboundEndpoint struct {
	Address string `json:"address"`
	Port    int    `json:"port"`
}

// ListOutbounds 从各实例 RawJSON 抽出出站列表，并从运行中的 outbound.Manager 填充实时流量计数。
// 每次返回都是缓存元素的拷贝，绝不就地修改 parsedMetaCache。
func ListOutbounds(rs *RS) []OutboundSnapshot {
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
	var out []OutboundSnapshot
	for _, key := range keys {
		srv := servers[key]
		cached := getParsedServerMeta(key, srv.RawJSON).outbounds
		if len(cached) == 0 {
			continue
		}
		var mgr v2outbound.Manager
		if srv.V2flyServer != nil {
			if feat := srv.V2flyServer.GetFeature(v2outbound.ManagerType()); feat != nil {
				mgr, _ = feat.(v2outbound.Manager)
			}
		}
		for _, ob := range cached {
			cp := ob
			if mgr != nil {
				if h := mgr.GetHandler(cp.Tag); h != nil {
					if sp, ok := h.(trafficStatsProvider); ok {
						up, down, active := sp.TrafficStats()
						cp.UploadBytes = up
						cp.DownloadBytes = down
						cp.ActiveConns = int(active)
					}
				}
			}
			out = append(out, cp)
		}
	}
	return out
}

// DirectTrafficSummary 汇总直连 freedom 出站（排除 redirect 转发型）的实时流量与活跃连接。
func DirectTrafficSummary(list []OutboundSnapshot) (upBytes, downBytes uint64, activeConns int) {
	for _, ob := range list {
		if ob.Protocol == "freedom" && !ob.IsRedirect {
			upBytes += ob.UploadBytes
			downBytes += ob.DownloadBytes
			activeConns += ob.ActiveConns
		}
	}
	return upBytes, downBytes, activeConns
}

// FindOutbound 按实例 key 与 tag 命中一条出站。
func FindOutbound(rs *RS, serverKey, tag string) (OutboundSnapshot, bool) {
	serverKey = strings.TrimSpace(serverKey)
	tag = strings.TrimSpace(tag)
	if serverKey == "" || tag == "" {
		return OutboundSnapshot{}, false
	}
	for _, ob := range ListOutbounds(rs) {
		if ob.ServerKey == serverKey && ob.Tag == tag {
			return ob, true
		}
	}
	return OutboundSnapshot{}, false
}

// RemoteOnly 状态页只展示远端出站；freedom/blackhole 等本地不进列表。
func RemoteOnly(list []OutboundSnapshot) []OutboundSnapshot {
	out := make([]OutboundSnapshot, 0, len(list))
	for _, ob := range list {
		if ob.Remote {
			out = append(out, ob)
		}
	}
	return out
}

// ParseOutbounds 解析单个实例 JSON 的 outbounds。
func ParseOutbounds(serverKey, raw string) []OutboundSnapshot {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil
	}
	var doc struct {
		Outbounds []outboundJSON `json:"outbounds"`
	}
	if err := json.Unmarshal([]byte(raw), &doc); err != nil {
		return nil
	}
	out := make([]OutboundSnapshot, 0, len(doc.Outbounds))
	for i, ob := range doc.Outbounds {
		item := snapshotFromOutbound(serverKey, i, ob)
		if item.Protocol == "" && item.Tag == "" && item.Address == "" {
			continue
		}
		out = append(out, item)
	}
	return out
}

func snapshotFromOutbound(serverKey string, idx int, ob outboundJSON) OutboundSnapshot {
	item := OutboundSnapshot{
		ServerKey: serverKey,
		Tag:       strings.TrimSpace(ob.Tag),
		Protocol:  strings.ToLower(strings.TrimSpace(ob.Protocol)),
	}
	if item.Tag == "" {
		item.Tag = "(" + strconv.Itoa(idx) + ")"
	}
	if ob.Stream != nil {
		item.Network = strings.TrimSpace(ob.Stream.Network)
		item.Security = strings.TrimSpace(ob.Stream.Security)
	}
	addr, port, isRedirect := endpointFromSettings(ob.Settings)
	item.Address = addr
	item.Port = port
	item.IsRedirect = item.Protocol == "freedom" && isRedirect
	item.Remote = remoteOutbound(item.Protocol, addr, port)
	return item
}

func remoteOutbound(protocol, addr string, port int) bool {
	if _, local := localOutboundProtocols[protocol]; local {
		return false
	}
	if addr == "" || port <= 0 || strings.EqualFold(addr, "localhost") {
		return false
	}
	ip := net.ParseIP(addr)
	if ip != nil && (ip.IsLoopback() || ip.IsUnspecified()) {
		return false
	}
	return true
}

func endpointFromSettings(raw json.RawMessage) (string, int, bool) {
	if len(raw) == 0 {
		return "", 0, false
	}
	var settings struct {
		Address   string             `json:"address"`
		Port      int                `json:"port"`
		Redirect  string             `json:"redirect"`
		Vnext     []outboundEndpoint `json:"vnext"`
		Servers   []outboundEndpoint `json:"servers"`
		Peers     []outboundEndpoint `json:"peers"`
		Receivers []outboundEndpoint `json:"receivers"`
	}
	if err := json.Unmarshal(raw, &settings); err != nil {
		return "", 0, false
	}
	hasRedirect := strings.TrimSpace(settings.Redirect) != ""
	if ep := firstEndpoint(settings.Vnext, settings.Servers, settings.Peers, settings.Receivers); ep.Address != "" || ep.Port > 0 {
		return strings.TrimSpace(ep.Address), ep.Port, hasRedirect
	}
	if addr := strings.TrimSpace(settings.Address); addr != "" {
		return addr, settings.Port, hasRedirect
	}
	addr, port := splitHostPort(settings.Redirect)
	return addr, port, hasRedirect
}

func firstEndpoint(groups ...[]outboundEndpoint) outboundEndpoint {
	for _, group := range groups {
		for _, ep := range group {
			if strings.TrimSpace(ep.Address) != "" || ep.Port > 0 {
				ep.Address = strings.TrimSpace(ep.Address)
				return ep
			}
		}
	}
	return outboundEndpoint{}
}

func splitHostPort(redirect string) (string, int) {
	redirect = strings.TrimSpace(redirect)
	if redirect == "" {
		return "", 0
	}
	host, portStr, err := net.SplitHostPort(redirect)
	if err != nil {
		return redirect, 0
	}
	port, _ := strconv.Atoi(portStr)
	return host, port
}
