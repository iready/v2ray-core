//go:build windows

package tunctl

import (
	"net"
	"strconv"
	"strings"

	"github.com/v2fly/v2ray-core/v5/app/tun/singtun"
)

const fakeDNSRouteDest = "198.18.0.0"
const fakeDNSRouteMask = "255.254.0.0"

var runFakeDNSRouteCmd = runHidden

// ensureWindowsFakeDNSRoute FakeDNS 段必须进 TUN：与 Linux 相同，proxy_list/geoip 常不含 198.18。
func ensureWindowsFakeDNSRoute(ifIndex int, tunIPv4 string) error {
	if ifIndex <= 0 {
		return nil
	}
	gw := tunPeerIPv4(tunIPv4)
	if gw == "" {
		return nil
	}
	clearWindowsFakeDNSRoute()
	ifIdx := strconv.Itoa(ifIndex)
	_, err := runFakeDNSRouteCmd("route", "add", fakeDNSRouteDest, "mask", fakeDNSRouteMask, gw, "metric", "1", "if", ifIdx)
	if err == nil {
		return nil
	}
	if _, changeErr := runFakeDNSRouteCmd("route", "change", fakeDNSRouteDest, "mask", fakeDNSRouteMask, gw, "metric", "1", "if", ifIdx); changeErr == nil {
		return nil
	}
	return err
}

func clearWindowsFakeDNSRoute() {
	_, _ = runFakeDNSRouteCmd("route", "delete", fakeDNSRouteDest, "mask", fakeDNSRouteMask)
}

func tunPeerIPv4(tunIPv4 string) string {
	ip := net.ParseIP(strings.TrimSpace(tunIPv4)).To4()
	if ip == nil {
		ip = net.ParseIP(singtun.DefaultTunIPv4).To4()
	}
	if ip == nil {
		return ""
	}
	peer := append(net.IP(nil), ip...)
	if peer[3]%2 == 1 {
		peer[3]++
	} else if peer[3] > 0 {
		peer[3]--
	}
	return peer.String()
}
