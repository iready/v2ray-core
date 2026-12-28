package dns

import (
	"net"
	"sync"
	"sync/atomic"
)

var (
	chinaBypassIPHook    atomic.Pointer[func([]net.IP)]
	extraBypassAHook     atomic.Pointer[func(string, []net.IP)]
	bypassDomainExcluder atomic.Pointer[func(string) bool]
	excludedBypassIPs    sync.Map // string(ip) -> struct{}
)

// SetBypassDomainExcluder 设置禁止写入 OS 绕行路由的域名判定函数（例如需要留在 TUN 内做本地 MITM 接管的域名）。
func SetBypassDomainExcluder(fn func(domain string) bool) {
	if fn == nil {
		bypassDomainExcluder.Store(nil)
		excludedBypassIPs.Range(func(k, _ any) bool {
			excludedBypassIPs.Delete(k)
			return true
		})
		return
	}
	bypassDomainExcluder.Store(&fn)
}

// IsBypassExcludedIP 判断指定 IP 是否归属于禁止 OS 绕行的域名。
func IsBypassExcludedIP(ip string) bool {
	if ip == "" {
		return false
	}
	_, ok := excludedBypassIPs.Load(ip)
	return ok
}

// SetChinaBypassIPHook 原子设置国内直连 A 记录回调（由 rocket/tunctl 注入，供预置 OS bypass）。
func SetChinaBypassIPHook(fn func(ips []net.IP)) {
	if fn == nil {
		chinaBypassIPHook.Store(nil)
		return
	}
	chinaBypassIPHook.Store(&fn)
}

// SetExtraBypassAHook 原子设置额外绕行域名 A 记录回调，用来给这些 IP 写系统绕行。
func SetExtraBypassAHook(fn func(domain string, ips []net.IP)) {
	if fn == nil {
		extraBypassAHook.Store(nil)
		return
	}
	extraBypassAHook.Store(&fn)
}

// NotifyARecordBypass 各 nameserver（UDP/DoH/TCP/QUIC）在 A 记录更新后统一调用。
// Darwin 默认国内 DNS 是 https+local（DoH），不能只挂在 UDP 路径。
func NotifyARecordBypass(domain string, ips []net.IP) {
	if len(ips) == 0 {
		return
	}
	if exclude := bypassDomainExcluder.Load(); exclude != nil && *exclude != nil && (*exclude)(domain) {
		for _, ip := range ips {
			if ip != nil {
				excludedBypassIPs.Store(ip.String(), struct{}{})
			}
		}
		return
	}
	if hook := chinaBypassIPHook.Load(); hook != nil && *hook != nil {
		(*hook)(ips)
	}
	if hook := extraBypassAHook.Load(); hook != nil && *hook != nil {
		(*hook)(domain, ips)
	}
}
