//go:build darwin

package tunctl

import "net"

// EnsureChinaBypassIP 为 geoip:cn 地址增量添加 OS bypass（DNS 解析后预置，避免首包进 TUN）。
// 不能把所有真解析 A 记录都写成系统绕行：模式 A 里，不在代理域名列表中的域名也会被国内 DNS 真解析，
// 但路由仍可能按 geoip:!cn 把「只有 IP、没有嗅探域名」的连接送到代理。
// 海外直连改在出站拨号时补系统绕行：freedom 会先用内置 DNS 解析成真实 IP 再拨号，拨号控制回调拿到的是这个 IP。
func EnsureChinaBypassIP(ip net.IP) {
	addr, ok := netipAddrFromIP(ip)
	if !ok || !isChinaIP(addr) {
		return
	}
	prepareDirectOutboundBypass(addr)
}

// EnsureExtraBypassIP 额外绕行域名的真实地址，不论是否国内都写系统绕行。
func EnsureExtraBypassIP(ip net.IP) {
	ensureDirectBypassForIP(ip)
}
