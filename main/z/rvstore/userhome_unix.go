//go:build !windows

package rvstore

import (
	"os"
	"syscall"
)

func statOwnerIDs(path string) (uid, gid int, ok bool) {
	info, err := os.Stat(path)
	if err != nil {
		return 0, 0, false
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok || st == nil {
		return 0, 0, false
	}
	return int(st.Uid), int(st.Gid), true
}

// EnsureUserOwned 当进程以 root 运行时，将新建或更新的数据文件归属回桌面登录用户，
// 避免 ~/.rv/agent.json 或日志被 root:wheel 锁死。
func EnsureUserOwned(path string) {
	if os.Geteuid() != 0 {
		return
	}
	_, _, uid, gid, ok := LoginUserInfo()
	if !ok || uid <= 0 {
		return
	}
	_ = os.Chown(path, uid, gid)
}
