//go:build !windows

package rocket

import (
	"os"
	"os/exec"
	"syscall"

	"github.com/v2fly/v2ray-core/v5/main/z/rvstore"
)

// applyNonRootCredential 在进程以 root（如 macOS LaunchDaemon）运行时，
// 将远程下发的 Execute 命令降权到桌面登录用户执行，收口暴露面。
func applyNonRootCredential(cmd *exec.Cmd) {
	if cmd == nil || os.Geteuid() != 0 {
		return
	}
	username, home, uid, gid, ok := rvstore.LoginUserInfo()
	if !ok || uid <= 0 {
		return
	}
	cmd.SysProcAttr = &syscall.SysProcAttr{
		Credential: &syscall.Credential{
			Uid: uint32(uid),
			Gid: uint32(gid),
		},
	}
	if home != "" {
		cmd.Env = append(os.Environ(), "HOME="+home, "USER="+username)
	}
}
