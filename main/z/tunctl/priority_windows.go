//go:build windows

package tunctl

import (
	"fmt"
	"strings"
	"sync/atomic"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	processPowerThrottlingInfoClass   = 4
	processPowerThrottlingVersion     = 1
	processPowerThrottlingExecSpeed   = 0x1
	processPowerThrottlingIgnoreTimer = 0x4
)

type processPowerThrottlingState struct {
	Version     uint32
	ControlMask uint32
	StateMask   uint32
}

var (
	kernel32DLL               = windows.NewLazySystemDLL("kernel32.dll")
	procSetProcessInformation = kernel32DLL.NewProc("SetProcessInformation")
	ecoQoSDisabled            atomic.Bool
)

// NormalizeProcessPriority 将用户输入归一为受支持的 Windows 优先级档位（空串默认 high）。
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

func windowsPriorityClassName(cls uint32) string {
	switch cls {
	case windows.IDLE_PRIORITY_CLASS:
		return "Idle"
	case windows.BELOW_NORMAL_PRIORITY_CLASS:
		return "BelowNormal"
	case windows.NORMAL_PRIORITY_CLASS:
		return "Normal"
	case windows.ABOVE_NORMAL_PRIORITY_CLASS:
		return "AboveNormal"
	case windows.HIGH_PRIORITY_CLASS:
		return "High"
	case windows.REALTIME_PRIORITY_CLASS:
		return "Realtime"
	default:
		return fmt.Sprintf("0x%x", cls)
	}
}

func targetPriorityClass(normalized string) uint32 {
	switch normalized {
	case "normal":
		return windows.NORMAL_PRIORITY_CLASS
	case "above_normal":
		return windows.ABOVE_NORMAL_PRIORITY_CLASS
	default:
		return windows.HIGH_PRIORITY_CLASS
	}
}

func setWindowsPowerThrottling(controlMask uint32) error {
	state := processPowerThrottlingState{
		Version:     processPowerThrottlingVersion,
		ControlMask: controlMask,
		StateMask:   0,
	}
	r1, _, callErr := procSetProcessInformation.Call(
		uintptr(windows.CurrentProcess()),
		processPowerThrottlingInfoClass,
		uintptr(unsafe.Pointer(&state)),
		unsafe.Sizeof(state),
	)
	if r1 == 0 {
		return callErr
	}
	return nil
}

func disableWindowsPowerThrottling() error {
	if err := procSetProcessInformation.Find(); err != nil {
		return nil
	}
	// Win11 支持同时关闭 EcoQoS (0x1) 与 timer resolution throttling (0x4)；
	// Win10 不识别 0x4 会整体返回 ERROR_INVALID_PARAMETER，此时降级仅关闭 0x1。
	if err := setWindowsPowerThrottling(processPowerThrottlingExecSpeed | processPowerThrottlingIgnoreTimer); err != nil {
		return setWindowsPowerThrottling(processPowerThrottlingExecSpeed)
	}
	return nil
}

// ApplyProcessPriority 立即调整当前进程优先级（high / above_normal / normal）并关闭 EcoQoS。
func ApplyProcessPriority(desired string) (prev string, current string, ecoDisabled bool, err error) {
	norm, ok := NormalizeProcessPriority(desired)
	if !ok {
		return "", "", ecoQoSDisabled.Load(), fmt.Errorf("unsupported priority %q", desired)
	}
	proc := windows.CurrentProcess()
	prevCls, _ := windows.GetPriorityClass(proc)
	wantCls := targetPriorityClass(norm)

	if prevCls != wantCls {
		err = windows.SetPriorityClass(proc, wantCls)
		if err != nil && wantCls == windows.HIGH_PRIORITY_CLASS {
			err = windows.SetPriorityClass(proc, windows.ABOVE_NORMAL_PRIORITY_CLASS)
		}
	}
	curCls, _ := windows.GetPriorityClass(proc)
	if throttleErr := disableWindowsPowerThrottling(); throttleErr == nil {
		ecoQoSDisabled.Store(true)
	}
	return windowsPriorityClassName(prevCls), windowsPriorityClassName(curCls), ecoQoSDisabled.Load(), err
}

// CurrentProcessPriority 返回当前进程调度优先级名称、是否偏低以及是否已禁用 EcoQoS。
func CurrentProcessPriority() (name string, low bool, ecoDisabled bool) {
	cls, err := windows.GetPriorityClass(windows.CurrentProcess())
	if err != nil {
		return "", false, ecoQoSDisabled.Load()
	}
	return windowsPriorityClassName(cls),
		cls == windows.BELOW_NORMAL_PRIORITY_CLASS || cls == windows.IDLE_PRIORITY_CLASS,
		ecoQoSDisabled.Load()
}
