//go:build !windows

package tunctl

import (
	"fmt"
	"strings"
)

// NormalizeProcessPriority 校验并归一化优先级档位（非 Windows 仅用于配置兼容）。
func NormalizeProcessPriority(raw string) (string, bool) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", "high":
		return "high", true
	case "above_normal", "abovenormal":
		return "above_normal", true
	case "normal":
		return "normal", true
	default:
		return "", false
	}
}

// ApplyProcessPriority 在非 Windows 平台返回不支持提示。
func ApplyProcessPriority(desired string) (prev string, current string, ecoDisabled bool, err error) {
	return "", "", false, fmt.Errorf("process priority is only supported on Windows")
}

// CurrentProcessPriority 在非 Windows 平台返回空。
func CurrentProcessPriority() (name string, low bool, ecoDisabled bool) {
	return "", false, false
}
