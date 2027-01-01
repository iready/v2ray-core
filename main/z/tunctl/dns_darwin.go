//go:build darwin

package tunctl

import (
	"context"
	"fmt"
	"log"
	"net"
	"os/exec"
	"strings"
	"time"

	"github.com/v2fly/v2ray-core/v5/app/tun/singtun"
)

const (
	darwinNetworkSetupTimeout = 5 * time.Second
	darwinDNSFlushTimeout     = 2 * time.Second
)

func runNetworkSetupOutput(args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), darwinNetworkSetupTimeout)
	defer cancel()
	return exec.CommandContext(ctx, "/usr/sbin/networksetup", args...).Output()
}

func runNetworkSetupCombined(args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), darwinNetworkSetupTimeout)
	defer cancel()
	return exec.CommandContext(ctx, "/usr/sbin/networksetup", args...).CombinedOutput()
}

type dnsSnapshot struct {
	service string
	servers []string
	dhcp    bool
}

func listDarwinNetworkServices() ([]string, error) {
	out, err := runNetworkSetupOutput("-listallnetworkservices")
	if err != nil {
		return nil, fmt.Errorf("list network services: %w", err)
	}
	var services []string
	for _, line := range strings.Split(string(out), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "An asterisk") {
			continue
		}
		if strings.HasPrefix(line, "*") {
			continue
		}
		services = append(services, line)
	}
	return services, nil
}

func getDarwinDNSServers(service string) (servers []string, dhcp bool, err error) {
	out, err := runNetworkSetupOutput("-getdnsservers", service)
	if err != nil {
		return nil, false, err
	}
	text := strings.TrimSpace(string(out))
	if text == "" {
		return nil, true, nil
	}
	lower := strings.ToLower(text)
	if strings.Contains(lower, "there aren't any dns servers") {
		return nil, true, nil
	}
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		if line != "" {
			servers = append(servers, line)
		}
	}
	return servers, false, nil
}

func setDarwinDNSServers(service string, servers ...string) error {
	args := []string{"-setdnsservers", service}
	if len(servers) == 0 {
		args = append(args, "Empty")
	} else {
		args = append(args, servers...)
	}
	out, err := runNetworkSetupCombined(args...)
	if err != nil {
		return fmt.Errorf("setdnsservers %s: %w (%s)", service, err, strings.TrimSpace(string(out)))
	}
	return nil
}

func parseDarwinNetworkServiceOrder(out string) ([]string, map[string]string) {
	var services []string
	res := make(map[string]string)
	var currentService string
	for _, raw := range strings.Split(out, "\n") {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "An asterisk") {
			continue
		}
		if strings.HasPrefix(line, "(") && strings.Contains(line, ")") && !strings.HasPrefix(line, "(Hardware Port:") {
			if strings.HasPrefix(line, "(*)") {
				currentService = ""
				continue
			}
			idx := strings.Index(line, ")")
			name := strings.TrimSpace(line[idx+1:])
			if name == "" || strings.HasPrefix(name, "*") {
				currentService = ""
				continue
			}
			currentService = name
			services = append(services, name)
			continue
		}
		if currentService != "" && strings.Contains(line, "Device:") {
			idx := strings.Index(line, "Device:")
			dev := strings.TrimSpace(line[idx+len("Device:"):])
			dev = strings.TrimSuffix(dev, ")")
			dev = strings.TrimSpace(dev)
			if dev != "" {
				res[currentService] = dev
			}
			currentService = ""
		}
	}
	return services, res
}

func resolveDarwinDNSServiceTargets() (active []string, inactive []string, err error) {
	if out, orderErr := runNetworkSetupOutput("-listnetworkserviceorder"); orderErr == nil {
		services, svcToDev := parseDarwinNetworkServiceOrder(string(out))
		if len(services) > 0 {
			defaultIface, _ := darwinDefaultRouteInterface()
			a, in := selectDarwinDNSServices(services, svcToDev, defaultIface, isDarwinDeviceActive)
			return a, in, nil
		}
	}
	services, err := listDarwinNetworkServices()
	if err != nil {
		return nil, nil, err
	}
	return services, nil, nil
}

func isDarwinDeviceActive(dev string) bool {
	if dev == "" {
		return false
	}
	ifc, err := net.InterfaceByName(dev)
	if err != nil || ifc.Flags&net.FlagUp == 0 {
		return false
	}
	return interfaceIPv4(dev) != ""
}

// selectDarwinDNSServices 将已启用网络服务按活跃度分桶：
// active 按「默认物理出口网卡优先 -> 其它 UP 且有 IPv4 的接口」排序；
// inactive 包含无连接/无 IPv4 的接口（如未插线的 Thunderbolt Bridge）。
func selectDarwinDNSServices(services []string, svcToDev map[string]string, defaultIface string, isActive func(string) bool) (active []string, inactive []string) {
	if len(svcToDev) == 0 {
		return append([]string(nil), services...), nil
	}
	var primary []string
	var otherActive []string
	for _, svc := range services {
		dev, ok := svcToDev[svc]
		if !ok || dev == "" {
			otherActive = append(otherActive, svc)
			continue
		}
		if defaultIface != "" && dev == defaultIface {
			primary = append(primary, svc)
		} else if isActive(dev) {
			otherActive = append(otherActive, svc)
		} else {
			inactive = append(inactive, svc)
		}
	}
	active = append(primary, otherActive...)
	return active, inactive
}

func applyDarwinSystemDNS(addr string) ([]dnsSnapshot, error) {
	addr = strings.TrimSpace(addr)
	if addr == "" {
		return nil, fmt.Errorf("empty dns address")
	}
	active, inactive, err := resolveDarwinDNSServiceTargets()
	if err != nil {
		return nil, err
	}
	targets := active
	if len(targets) == 0 {
		// 极早期启动阶段 Wi-Fi 尚未拿到 DHCP IP，回退尝试全部已启用服务但不因单个非活跃口回滚其它成功口。
		targets = inactive
	}

	var snapshots []dnsSnapshot
	var firstErr error
	for _, service := range targets {
		prev, dhcp, err := getDarwinDNSServers(service)
		if err != nil {
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		if err := setDarwinDNSServers(service, addr); err != nil {
			log.Printf("设置网络服务 %s DNS 失败（跳过以免阻塞主网卡）: %v", service, err)
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		snapshots = append(snapshots, dnsSnapshot{
			service: service,
			servers: append([]string(nil), prev...),
			dhcp:    dhcp,
		})
	}
	if len(snapshots) == 0 {
		if firstErr != nil {
			return nil, firstErr
		}
		return nil, fmt.Errorf("no network services updated for dns %s", addr)
	}
	return snapshots, nil
}

func restoreDarwinSystemDNS(snapshots []dnsSnapshot) error {
	var first error
	for i := len(snapshots) - 1; i >= 0; i-- {
		snap := snapshots[i]
		var err error
		if snap.dhcp || len(snap.servers) == 0 {
			err = setDarwinDNSServers(snap.service)
		} else {
			err = setDarwinDNSServers(snap.service, snap.servers...)
		}
		if err != nil && first == nil {
			first = err
		}
	}
	return first
}

func isStaleTUNDNS(servers []string, tunIP string) bool {
	if len(servers) == 0 {
		return false
	}
	allowed := map[string]struct{}{
		strings.TrimSpace(tunIP):   {},
		singtun.DarwinDNSForwardIP: {},
		singtun.DefaultTunIPv4:     {},
	}
	for _, legacy := range singtun.LegacyTunIPv4s {
		allowed[strings.TrimSpace(legacy)] = struct{}{}
	}
	for _, server := range servers {
		if _, ok := allowed[strings.TrimSpace(server)]; !ok {
			return false
		}
	}
	return true
}

func flushDarwinDNSCache() {
	ctx, cancel := context.WithTimeout(context.Background(), darwinDNSFlushTimeout)
	defer cancel()
	_ = exec.CommandContext(ctx, "/usr/bin/dscacheutil", "-flushcache").Run()
	_ = exec.CommandContext(ctx, "/usr/bin/killall", "-HUP", "mDNSResponder").Run()
}

// ensureDarwinSystemDNS 检查已启用活跃网络服务的 DNS 是否仍指向 addr；若被外部 VPN 断开或休眠唤醒清空，则补设且不改动原始 dnsSnapshots。
func ensureDarwinSystemDNS(addr string) (repaired int, err error) {
	addr = strings.TrimSpace(addr)
	if addr == "" {
		return 0, fmt.Errorf("empty dns address")
	}
	active, inactive, err := resolveDarwinDNSServiceTargets()
	if err != nil {
		return 0, err
	}
	targets := active
	if len(targets) == 0 {
		targets = inactive
	}
	var first error
	for _, service := range targets {
		servers, dhcp, err := getDarwinDNSServers(service)
		if err != nil {
			continue
		}
		if !dhcp && len(servers) == 1 && strings.TrimSpace(servers[0]) == addr {
			continue
		}
		if err := setDarwinDNSServers(service, addr); err != nil {
			if first == nil {
				first = err
			}
			continue
		}
		repaired++
	}
	if repaired > 0 {
		flushDarwinDNSCache()
	}
	return repaired, first
}

// RepairStaleTUNDNS 将仍指向 Rocket DNS 转发地址的系统 DNS 恢复为 DHCP。
func RepairStaleTUNDNS(tunIP string) (repaired int, err error) {
	tunIP = strings.TrimSpace(tunIP)
	if tunIP == "" {
		return 0, fmt.Errorf("empty tun ip")
	}
	services, err := listDarwinNetworkServices()
	if err != nil {
		return 0, err
	}
	var first error
	for _, service := range services {
		servers, _, err := getDarwinDNSServers(service)
		if err != nil {
			if first == nil {
				first = err
			}
			continue
		}
		if !isStaleTUNDNS(servers, tunIP) {
			continue
		}
		if err := setDarwinDNSServers(service); err != nil {
			if first == nil {
				first = err
			}
			continue
		}
		repaired++
	}
	if repaired > 0 {
		flushDarwinDNSCache()
	}
	return repaired, first
}
