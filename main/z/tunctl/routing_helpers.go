package tunctl

import (
	"encoding/json"
	"strings"
)

type routingRule struct {
	InboundTag  json.RawMessage `json:"inboundTag"`
	OutboundTag string          `json:"outboundTag"`
	Domain      json.RawMessage `json:"domain"`
	Domains     json.RawMessage `json:"domains"`
	IP          json.RawMessage `json:"ip"`
	Port        json.RawMessage `json:"port"`
	Network     json.RawMessage `json:"network"`
	Protocol    json.RawMessage `json:"protocol"`
	Source      json.RawMessage `json:"source"`
	User        json.RawMessage `json:"user"`
	Attrs       json.RawMessage `json:"attrs"`
}

func hasRawValue(raw json.RawMessage) bool {
	s := strings.TrimSpace(string(raw))
	return s != "" && s != "null" && s != `""` && s != "[]" && s != "{}"
}

func matchesCommaTagList(rawTag, target string) bool {
	for _, part := range strings.Split(rawTag, ",") {
		if strings.TrimSpace(part) == target {
			return true
		}
	}
	return false
}

func ruleMatchesTunInbound(raw json.RawMessage, tunTag string) bool {
	if len(raw) == 0 {
		return true
	}
	var one string
	if err := json.Unmarshal(raw, &one); err == nil {
		one = strings.TrimSpace(one)
		if one == "" {
			return true
		}
		return matchesCommaTagList(one, tunTag)
	}
	var many []string
	if err := json.Unmarshal(raw, &many); err == nil {
		if len(many) == 0 {
			return true
		}
		for _, tag := range many {
			if matchesCommaTagList(tag, tunTag) {
				return true
			}
		}
		return false
	}
	return true
}

func collectIPTokens(raw json.RawMessage) []string {
	if len(raw) == 0 {
		return nil
	}
	var one string
	if err := json.Unmarshal(raw, &one); err == nil {
		return []string{one}
	}
	var many []string
	if err := json.Unmarshal(raw, &many); err == nil {
		return many
	}
	return nil
}

func isDirectOutbound(tag string) bool {
	tag = strings.ToLower(strings.TrimSpace(tag))
	return tag == "direct" || tag == "freedom"
}

func isBlockOutbound(tag string) bool {
	tag = strings.ToLower(strings.TrimSpace(tag))
	return tag == "block" || tag == "blocked" || tag == "blackhole"
}
