package rvstore

import "strings"

// EnsureBuildRocketURL 若编译时注入了默认控制面地址，且 agent.json 中当前生效地址不同，
// 则将当前预设迁移为编译默认地址（避免老的 agent.json 仍指向旧公网地址）。
func EnsureBuildRocketURL(c Connection) (Connection, bool) {
	want := strings.TrimSpace(buildDefaultRocketURL)
	if want == "" {
		return c, false
	}
	cur := strings.TrimSpace(c.ResolvedAddr())
	if cur == want {
		return c, false
	}
	name := strings.TrimSpace(buildDefaultRocketName)
	if name == "" {
		name = "prod"
	}
	presets := append([]AddressPreset(nil), c.Presets...)
	updated := false
	if c.Active != "" {
		for i := range presets {
			if presets[i].Name == c.Active {
				presets[i].URL = want
				updated = true
				break
			}
		}
	}
	if !updated {
		for i := range presets {
			if presets[i].Name == name {
				presets[i].URL = want
				c.Active = name
				updated = true
				break
			}
		}
	}
	if !updated {
		presets = append([]AddressPreset{{Name: name, URL: want}}, presets...)
		c.Active = name
	}
	c.Presets = presets
	return c, true
}
