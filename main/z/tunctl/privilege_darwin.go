//go:build darwin

package tunctl

import "os"

// IsElevated macOS 单进程模式下是否以 root 运行（LaunchDaemon）。
func IsElevated() bool { return os.Geteuid() == 0 }
