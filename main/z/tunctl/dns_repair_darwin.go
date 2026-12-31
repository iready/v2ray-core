//go:build darwin

package tunctl

import "github.com/v2fly/v2ray-core/v5/app/tun/singtun"

// RepairStaleSystemDNS 在 TUN 未运行时清除残留的系统 DNS（100.127.0.1 及历史地址）。
func RepairStaleSystemDNS() error {
	stopDarwinDNSForward()
	_, err := RepairStaleTUNDNS(singtun.DefaultTunIPv4)
	return err
}
