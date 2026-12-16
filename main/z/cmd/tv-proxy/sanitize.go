package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"

	core "github.com/v2fly/v2ray-core/v5"
	"github.com/v2fly/v2ray-core/v5/infra/conf/serial"
)

type OutboundSummary struct {
	Tag      string `json:"tag"`
	Protocol string `json:"protocol"`
	Address  string `json:"address"`
	Port     int    `json:"port"`
}

var localOutboundProtocols = map[string]struct{}{
	"freedom":   {},
	"blackhole": {},
	"dns":       {},
	"loopback":  {},
}

// SanitizeForTVProxy strips desktop TUN/DNS/fakedns/geodata/bind-interface
// constructs from a Rocket v2fly JSON payload, replaces inbounds with a single
// loopback HTTP proxy on httpPort, and routes all tv-http traffic directly to
// the first remote outbound without loading geoip/geosite files.
func SanitizeForTVProxy(rawJSON string, httpPort int) (*core.Config, []byte, OutboundSummary, error) {
	if httpPort <= 0 || httpPort > 65535 {
		return nil, nil, OutboundSummary{}, fmt.Errorf("invalid http port: %d", httpPort)
	}
	var doc map[string]any
	if err := json.Unmarshal([]byte(strings.TrimSpace(rawJSON)), &doc); err != nil {
		return nil, nil, OutboundSummary{}, fmt.Errorf("unmarshal v2ray json: %w", err)
	}
	if doc == nil {
		return nil, nil, OutboundSummary{}, fmt.Errorf("empty json config object")
	}

	delete(doc, "services")
	delete(doc, "dns")
	delete(doc, "fakedns")
	delete(doc, "api")
	delete(doc, "stats")
	doc["log"] = map[string]any{"loglevel": "warning"}

	rawOutbounds, _ := doc["outbounds"].([]any)
	var summary *OutboundSummary
	for idx, entry := range rawOutbounds {
		ob, ok := entry.(map[string]any)
		if !ok {
			continue
		}
		stripOutboundBindInterface(ob)

		proto := strings.ToLower(strings.TrimSpace(asString(ob["protocol"])))
		if _, isLocal := localOutboundProtocols[proto]; isLocal || proto == "" {
			continue
		}
		tag := strings.TrimSpace(asString(ob["tag"]))
		if tag == "" {
			tag = fmt.Sprintf("remote-%d", idx)
			ob["tag"] = tag
		}
		if summary == nil {
			addr, port := extractEndpoint(ob["settings"])
			summary = &OutboundSummary{
				Tag:      tag,
				Protocol: proto,
				Address:  addr,
				Port:     port,
			}
		}
	}

	if summary == nil {
		return nil, nil, OutboundSummary{}, fmt.Errorf("no remote outbound found in pushed config")
	}

	doc["inbounds"] = []any{
		map[string]any{
			"tag":      "tv-http",
			"listen":   "127.0.0.1",
			"port":     httpPort,
			"protocol": "http",
		},
	}
	doc["routing"] = map[string]any{
		"domainStrategy": "AsIs",
		"rules": []any{
			map[string]any{
				"type":        "field",
				"inboundTag":  []string{"tv-http"},
				"outboundTag": summary.Tag,
			},
		},
	}

	outBytes, err := json.Marshal(doc)
	if err != nil {
		return nil, nil, OutboundSummary{}, fmt.Errorf("marshal sanitized json: %w", err)
	}
	v2Cfg, err := serial.LoadJSONConfig(bytes.NewReader(outBytes))
	if err != nil {
		return nil, nil, OutboundSummary{}, fmt.Errorf("load sanitized v2ray config: %w", err)
	}
	return v2Cfg, outBytes, *summary, nil
}

func stripOutboundBindInterface(ob map[string]any) {
	stream, _ := ob["streamSettings"].(map[string]any)
	if stream == nil {
		return
	}
	sockopt, _ := stream["sockopt"].(map[string]any)
	if sockopt == nil {
		return
	}
	delete(sockopt, "interface")
	delete(sockopt, "dialerProxy")
	delete(sockopt, "mark")
	delete(sockopt, "tproxy")
	if len(sockopt) == 0 {
		delete(stream, "sockopt")
	}
}

func extractEndpoint(settingsRaw any) (string, int) {
	settings, _ := settingsRaw.(map[string]any)
	if settings == nil {
		return "", 0
	}
	for _, key := range []string{"servers", "vnext"} {
		list, _ := settings[key].([]any)
		if len(list) == 0 {
			continue
		}
		first, _ := list[0].(map[string]any)
		if first == nil {
			continue
		}
		addr := strings.TrimSpace(asString(first["address"]))
		port := asInt(first["port"])
		if addr != "" {
			return addr, port
		}
	}
	return "", 0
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
	default:
		return 0
	}
}
