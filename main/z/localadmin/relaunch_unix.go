//go:build !windows

package localadmin

import (
	"os"
	"syscall"

	"github.com/v2fly/v2ray-core/v5/main/z/regService"
)

func spawnElevatedRelaunch() error {
	if regService.ManagedByLaunchAgent() {
		return nil
	}
	if regService.AutoStartInstalled() {
		if err := regService.RunAutoStart(); err == nil {
			return nil
		}
	}
	return spawnRelaunch()
}

// spawnRelaunch 拉起替身进程。systemd / LaunchAgent 托管时由守护进程负责重启：
// 自己再拉一个会与 KeepAlive 拉起的实例互相撞车，后起者不断“已有实例”退出并被反复重启。
func spawnRelaunch() error {
	if os.Getenv("INVOCATION_ID") != "" || regService.ManagedByLaunchAgent() {
		return nil
	}
	cmd, err := newRelaunchCmd()
	if err != nil {
		return err
	}
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	return cmd.Start()
}
