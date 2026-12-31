//go:build !windows && !darwin

package tunctl

// IsElevated Linux 由 CAP_NET_ADMIN / systemd root 路径负责。
func IsElevated() bool { return true }
