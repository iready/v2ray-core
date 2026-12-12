package rocket

import (
	"encoding/json"
	"sort"
	"strconv"
	"strings"
)

// InboundSnapshot 运行配置里的入站。Port 保留原文，端口范围不会被截成单个数字。
type InboundSnapshot struct {
	ServerKey string `json:"server_key"`
	Tag       string `json:"tag"`
	Protocol  string `json:"protocol"`
	Listen    string `json:"listen,omitempty"`
	Port      string `json:"port,omitempty"`
	Network   string `json:"network,omitempty"`
	Security  string `json:"security,omitempty"`
}

type inboundJSON struct {
	Tag      string          `json:"tag"`
	Protocol string          `json:"protocol"`
	Listen   string          `json:"listen"`
	Port     json.RawMessage `json:"port"`
	Settings json.RawMessage `json:"settings"`
	Stream   *streamJSON     `json:"streamSettings"`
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
		out = append(out, ParseInbounds(key, servers[key].RawJSON)...)
	}
	return out
}

// ParseInbounds 解析单个实例 JSON 的 inbounds 和 services.tun。
func ParseInbounds(serverKey, raw string) []InboundSnapshot {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil
	}
	var doc struct {
		Inbounds []inboundJSON `json:"inbounds"`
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
	out := make([]InboundSnapshot, 0, len(doc.Inbounds)+1)
	for i, in := range doc.Inbounds {
		item := snapshotFromInbound(serverKey, i, in)
		if item.Protocol == "" && item.Port == "" {
			continue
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
		})
	}
	return out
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
	if in.Stream != nil {
		item.Network = strings.TrimSpace(in.Stream.Network)
		item.Security = strings.TrimSpace(in.Stream.Security)
	}
	if item.Network == "" {
		var settings struct {
			Network string `json:"network"`
		}
		_ = json.Unmarshal(in.Settings, &settings)
		item.Network = strings.TrimSpace(settings.Network)
	}
	return item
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
