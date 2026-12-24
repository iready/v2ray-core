package regService

import (
	"os"
	"strings"
)

const launchAgentLabelPrefix = "rocket."

// InContainer 是否在容器内运行（无 systemd 托管）。
func InContainer() bool {
	_, err := os.Stat("/.dockerenv")
	return err == nil
}

// ManagedByLaunchAgent 当前进程是否由本程序注册的 LaunchAgent 拉起。
// launchd 会把任务 Label 写进 XPC_SERVICE_NAME；终端（如 iTerm）也会设置该变量，所以必须比对 Label 前缀。
func ManagedByLaunchAgent() bool {
	return strings.HasPrefix(os.Getenv("XPC_SERVICE_NAME"), launchAgentLabelPrefix)
}
