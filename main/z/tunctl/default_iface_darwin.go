//go:build darwin

package tunctl

import (
	"net"
	"os/exec"
	"strings"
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

func parseDarwinRouteGetDefault(out string) (gateway, iface string) {
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		switch {
		case strings.HasPrefix(line, "gateway:"):
			gateway = strings.TrimSpace(strings.TrimPrefix(line, "gateway:"))
		case strings.HasPrefix(line, "interface:"):
			iface = strings.TrimSpace(strings.TrimPrefix(line, "interface:"))
		}
	}
	return gateway, iface
}

func parseDarwinPhysicalDefaultFromNetstat(out string) (gateway, iface string) {
	for _, line := range strings.Split(out, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 4 || fields[0] != "default" {
			continue
		}
		gw := fields[1]
		netif := fields[3]
		if !isIPv4String(gw) || isVirtualBindIfaceName(netif) {
			continue
		}
		return gw, netif
	}
	return "", ""
}

func isIPv4String(s string) bool {
	ip := net.ParseIP(strings.TrimSpace(s))
	return ip != nil && ip.To4() != nil
}

// darwinDefaultPhysicalEndpoint 返回默认物理出口的网关、本机 IPv4 和网卡名。
// 若 OpenVPN 等临时把 default 改到 utun/link#，回退扫描 netstat 找物理网卡的默认路由。
func darwinDefaultPhysicalEndpoint() (gateway, src, iface string, err error) {
	if out, rerr := exec.Command("/sbin/route", "-n", "get", "default").Output(); rerr == nil {
		gw, ifc := parseDarwinRouteGetDefault(string(out))
		if isIPv4String(gw) && ifc != "" && !isVirtualBindIfaceName(ifc) {
			return gw, interfaceIPv4(ifc), ifc, nil
		}
	}
	out, err := exec.Command("/usr/sbin/netstat", "-rn", "-f", "inet").Output()
	if err != nil {
		return "", "", "", err
	}
	gw, ifc := parseDarwinPhysicalDefaultFromNetstat(string(out))
	if gw == "" || ifc == "" {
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
