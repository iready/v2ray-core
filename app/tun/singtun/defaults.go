package singtun

const (
	// DefaultTunIPv4 TUN 接口与系统 DNS 转发地址。
	// 使用 CGNAT 段，避开常见办公室私网（10/8、172.16/12、192.168/16）。
	DefaultTunIPv4   = "100.127.0.1"
	DefaultTunPrefix = 30
)

// LegacyTunIPv4s 历史默认 TUN 地址；升级后仍按残留系统 DNS 清理。
var LegacyTunIPv4s = []string{"172.19.0.1"}
