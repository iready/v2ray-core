//go:build darwin

package helper

import (
	"errors"
	"net"
	"net/netip"
	"strings"

	"golang.org/x/net/route"
	"golang.org/x/sys/unix"
)

// darwinRoute 内核路由表中的一条 IPv4 路由。
type darwinRoute struct {
	Dst     netip.Prefix
	Gateway netip.Addr // 非网关路由（-interface / link#）为零值
	Ifa     netip.Addr
	Iface   string
	Scoped  bool
	Static  bool
}

var errNoDarwinDefaultRoute = errors.New("default gateway not found")

// fetchDarwinRoutes 经 sysctl(NET_RT_DUMP) 读路由表。
// 不能用 /sbin/route get 或“先 add 看 File exists”探测：两者都会往 routing socket 写消息，
// sing-tun 的网络变化监听收到后会再触发一轮网关对账，形成约 1s 一次的自激循环。
func fetchDarwinRoutes() ([]darwinRoute, error) {
	rib, err := route.FetchRIB(unix.AF_INET, route.RIBTypeRoute, 0)
	if err != nil {
		return nil, err
	}
	msgs, err := route.ParseRIB(route.RIBTypeRoute, rib)
	if err != nil {
		return nil, err
	}
	names := map[int]string{}
	if ifs, ierr := net.Interfaces(); ierr == nil {
		for _, ifc := range ifs {
			names[ifc.Index] = ifc.Name
		}
	}
	return parseDarwinRoutes(msgs, names), nil
}

func parseDarwinRoutes(msgs []route.Message, ifNames map[int]string) []darwinRoute {
	var out []darwinRoute
	for _, m := range msgs {
		rm, ok := m.(*route.RouteMessage)
		if !ok || rm.Flags&unix.RTF_UP == 0 || len(rm.Addrs) <= unix.RTAX_NETMASK {
			continue
		}
		dst, ok := rm.Addrs[unix.RTAX_DST].(*route.Inet4Addr)
		if !ok {
			continue
		}
		bits := -1
		if rm.Flags&unix.RTF_HOST != 0 {
			bits = 32
		} else if mask, ok := rm.Addrs[unix.RTAX_NETMASK].(*route.Inet4Addr); ok {
			if ones, size := net.IPMask(mask.IP[:]).Size(); size == 32 {
				bits = ones
			}
		} else if dst.IP == [4]byte{} {
			bits = 0
		}
		if bits < 0 {
			continue
		}
		r := darwinRoute{
			Dst:    netip.PrefixFrom(netip.AddrFrom4(dst.IP), bits).Masked(),
			Iface:  ifNames[rm.Index],
			Scoped: rm.Flags&unix.RTF_IFSCOPE != 0,
			Static: rm.Flags&unix.RTF_STATIC != 0,
		}
		if gw, ok := rm.Addrs[unix.RTAX_GATEWAY].(*route.Inet4Addr); ok && rm.Flags&unix.RTF_GATEWAY != 0 {
			r.Gateway = netip.AddrFrom4(gw.IP)
		}
		if len(rm.Addrs) > unix.RTAX_IFA {
			if ifa, ok := rm.Addrs[unix.RTAX_IFA].(*route.Inet4Addr); ok {
				r.Ifa = netip.AddrFrom4(ifa.IP)
			}
		}
		out = append(out, r)
	}
	return out
}

// parseRoutePrefix 把 "1.2.3.4" 或 "1.2.0.0/16" 解析为 IPv4 前缀。
func parseRoutePrefix(s string) (netip.Prefix, bool) {
	s = strings.TrimSpace(s)
	if strings.Contains(s, "/") {
		p, err := netip.ParsePrefix(s)
		if err != nil || !p.Addr().Is4() {
			return netip.Prefix{}, false
		}
		return p.Masked(), true
	}
	a, err := netip.ParseAddr(s)
	if err != nil || !a.Is4() {
		return netip.Prefix{}, false
	}
	return netip.PrefixFrom(a, 32), true
}

// darwinRouteFor 返回目的网段与 dst 完全相同的全局（非 scoped）路由。
func darwinRouteFor(routes []darwinRoute, dst netip.Prefix) (darwinRoute, bool) {
	for _, r := range routes {
		if !r.Scoped && r.Dst == dst {
			return r, true
		}
	}
	return darwinRoute{}, false
}

// darwinDefaultPhysical 取物理网卡默认网关：先看全局 default；外部 VPN 把它改到 utun 时，
// 回退到物理网卡上的 scoped default（netstat 里带 I 标志的那条）。
func darwinDefaultPhysical(routes []darwinRoute, isVirtual func(string) bool) (gateway netip.Addr, iface string, ok bool) {
	for _, scoped := range []bool{false, true} {
		for _, r := range routes {
			if r.Scoped != scoped || r.Dst.Bits() != 0 || !r.Gateway.IsValid() || isVirtual(r.Iface) {
				continue
			}
			return r.Gateway, r.Iface, true
		}
	}
	return netip.Addr{}, "", false
}

// DarwinDefaultPhysicalRoute 读路由表取物理默认网关与网卡；isVirtual 判定哪些网卡是隧道口。
func DarwinDefaultPhysicalRoute(isVirtual func(string) bool) (gateway, iface string, err error) {
	routes, err := fetchDarwinRoutes()
	if err != nil {
		return "", "", err
	}
	gw, ifc, ok := darwinDefaultPhysical(routes, isVirtual)
	if !ok {
		return "", "", errNoDarwinDefaultRoute
	}
	return gw.String(), ifc, nil
}

// darwinRouteCurrent 表里已有同网关、同源地址的条目时无需重写；重写会产生路由消息并再次触发对账。
func darwinRouteCurrent(routes []darwinRoute, dst, gateway, src string) bool {
	p, ok := parseRoutePrefix(dst)
	if !ok {
		return false
	}
	r, ok := darwinRouteFor(routes, p)
	if !ok || !r.Gateway.IsValid() || r.Gateway.String() != gateway {
		return false
	}
	return src == "" || !r.Ifa.IsValid() || r.Ifa.String() == src
}

// deadDarwinHostRoutes 找出源地址已不在任何网卡上的静态 host 网关路由。
// 这类条目连接必然报 can't assign requested address；helper 重启或动态表清空后它们不在内存里，
// 切网时不会被改到新网关，只能按路由表本身识别。
func deadDarwinHostRoutes(routes []darwinRoute, local map[netip.Addr]bool) []string {
	var dead []string
	for _, r := range routes {
		if r.Scoped || !r.Static || r.Dst.Bits() != 32 || !r.Gateway.IsValid() || !r.Ifa.IsValid() || local[r.Ifa] {
			continue
		}
		dead = append(dead, r.Dst.Addr().String())
	}
	return dead
}

// pruneDeadDarwinBypassHosts 删除源地址已失效的 host 绕行路由，返回被删的主机。
func pruneDeadDarwinBypassHosts() []string {
	routes, err := fetchDarwinRoutes()
	if err != nil {
		return nil
	}
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return nil
	}
	local := make(map[netip.Addr]bool, len(addrs))
	for _, a := range addrs {
		if n, ok := a.(*net.IPNet); ok {
			if ip, ok := netip.AddrFromSlice(n.IP.To4()); ok && !ip.IsLoopback() {
				local[ip] = true
			}
		}
	}
	// 断网或 DHCP 续租的空窗期本机没有地址，此时所有绕行都会被判失效，等拿到地址再清。
	if len(local) == 0 {
		return nil
	}
	dead := deadDarwinHostRoutes(routes, local)
	for _, host := range dead {
		_, _ = runDarwinRoute("-n", "delete", "-host", host)
	}
	return dead
}

type tunRouteAction int

const (
	tunRouteKeep    tunRouteAction = iota // 已指向本机 TUN
	tunRouteAdd                           // 表里没有，补装
	tunRouteRepair                        // 被改写到物理网卡（流量绕过 TUN），删掉重装
	tunRouteForeign                       // 被其它隧道口占用（外部 VPN），不抢占
)

func planDarwinTUNRoute(routes []darwinRoute, dst netip.Prefix, ifName string) tunRouteAction {
	r, ok := darwinRouteFor(routes, dst)
	switch {
	case !ok:
		return tunRouteAdd
	case r.Iface == ifName:
		return tunRouteKeep
	case isDarwinVirtualIface(r.Iface):
		return tunRouteForeign
	default:
		return tunRouteRepair
	}
}
