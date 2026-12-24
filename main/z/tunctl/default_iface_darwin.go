//go:build darwin

package tunctl

import (
	"net"

	"github.com/v2fly/v2ray-core/v5/main/z/helper"
)

// darwinDefaultRouteInterface 读取系统默认路由出口物理网卡（如 en0），忽略 utun 等虚拟隧道口。
func darwinDefaultRouteInterface() (string, error) {
	_, _, iface, err := darwinDefaultPhysicalEndpoint()
	if err != nil || iface == "" {
		return "", errNoDefaultRouteIface
	}
	return iface, nil
}

func darwinDefaultGateway() (string, error) {
	gw, _, _, err := darwinDefaultPhysicalEndpoint()
	if err != nil || gw == "" {
		return "", errNoDefaultRouteIface
	}
	return gw, nil
}

// darwinDefaultPhysicalEndpoint 返回默认物理出口的网关、本机 IPv4 和网卡名。
// 若 OpenVPN 等临时把 default 改到 utun/link#，回退到物理网卡上的 scoped default。
// 网关对账每次路由变化都会调用，必须读路由表（sysctl），用 route get 会产生路由消息、自己再触发对账。
func darwinDefaultPhysicalEndpoint() (gateway, src, iface string, err error) {
	gw, ifc, err := helper.DarwinDefaultPhysicalRoute(isVirtualBindIfaceName)
	if err != nil {
		return "", "", "", errNoDefaultRouteIface
	}
	return gw, interfaceIPv4(ifc), ifc, nil
}

// darwinDefaultEndpoint 是这次直出贴着的网关和本机 IPv4。只比网关会漏掉同一路由器下 DHCP 换地址。
func darwinDefaultEndpoint() (gateway, src string, err error) {
	gw, src, _, err := darwinDefaultPhysicalEndpoint()
	return gw, src, err
}

func interfaceIPv4(name string) string {
	ifc, err := net.InterfaceByName(name)
	if err != nil {
		return ""
	}
	addrs, err := ifc.Addrs()
	if err != nil {
		return ""
	}
	for _, a := range addrs {
		n, ok := a.(*net.IPNet)
		if !ok || n.IP == nil {
			continue
		}
		ip4 := n.IP.To4()
		if ip4 == nil || ip4.IsLinkLocalUnicast() {
			continue
		}
		return ip4.String()
	}
	return ""
}

func attachmentKey(gateway, src string) string {
	if src == "" {
		return gateway
	}
	return gateway + " " + src
}

func preferredAutoBindInterface() (string, error) {
	if name, err := darwinDefaultRouteInterface(); err == nil {
		iface, err := net.InterfaceByName(name)
		if err == nil && ifaceIsBindCandidate(*iface) {
			return name, nil
		}
	}
	return "", errNoDefaultRouteIface
}
