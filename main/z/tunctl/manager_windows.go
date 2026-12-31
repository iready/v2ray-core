//go:build windows

package tunctl

import (
	"log"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/v2fly/v2ray-core/v5/app/tun/singtun"
)

// Windows：路由与 TUN 适配器 DNS 由 sing-tun AutoRoute 独占（同 sing-box），不改物理网卡 DNS。

type Manager struct {
	mu            sync.Mutex
	active        bool
	ifName        string
	tunIPv4       string
	bypassPlan    BypassPlan
	routePlan     RoutePlan
	routesApplied bool
}

var defaultManager = &Manager{}

func Default() *Manager { return defaultManager }

type Status struct {
	Enabled         bool   `json:"enabled"`
	HelperInstalled bool   `json:"helper_installed"`
	IfName          string `json:"if_name,omitempty"`
	Error           string `json:"error,omitempty"`
}

func (m *Manager) HelperInstalled() bool { return IsElevated() }

func (m *Manager) Status() Status {
	m.mu.Lock()
	defer m.mu.Unlock()
	st := Status{
		Enabled:         m.active && !userOptedOut(),
		HelperInstalled: IsElevated(),
		IfName:          m.ifName,
	}
	if !st.HelperInstalled {
		st.Error = "not elevated: run as Administrator"
	}
	return st
}

func (m *Manager) SetBypassPlan(plan BypassPlan) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.bypassPlan = plan
	ApplyBypassPlatform(plan)
}

func (m *Manager) SetRoutePlan(plan RoutePlan) {
	m.mu.Lock()
	m.routePlan = plan
	m.mu.Unlock()
}

func (m *Manager) SetBypassHosts(hosts []string) {
	m.SetBypassPlan(BypassPlan{Hosts: hosts, RouteExcludes: singtun.DefaultRouteExcludePrefixes()})
}

func (m *Manager) ApplyBypass() error { return nil }

func (m *Manager) EnableFromConfig(raw string) error {
	p := ParseTUNParams(raw)
	inet4, _ := p.FirstInet4()
	return m.Enable(p.Name, p.MTU, inet4)
}

func (m *Manager) Enable(name string, mtu uint32, tunIPv4 string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.active {
		return nil
	}
	_ = name
	_ = mtu
	if tunIPv4 == "" {
		tunIPv4 = singtun.DefaultTunIPv4
	}
	m.tunIPv4 = tunIPv4
	singtun.SetPlatform(singtun.Platform{
		AutoRoute:             true,
		ExternalConfiguration: false,
		RouteExcludeAddresses: append([]netip.Prefix(nil), m.bypassPlan.RouteExcludes...),
		BypassHosts:           append([]string(nil), m.bypassPlan.Hosts...),
	})
	m.active = true
	m.ifName = ""
	return nil
}

func (m *Manager) Disable() error {
	clearWindowsNrpt()
	m.mu.Lock()
	clearWindowsFakeDNSRoute()
	singtun.ResetPlatform()
	singtun.ClearBypassDecisionCache()
	m.active = false
	m.ifName = ""
	m.tunIPv4 = ""
	m.routesApplied = false
	m.mu.Unlock()
	return nil
}

func (m *Manager) ApplyRoutes() error {
	m.mu.Lock()
	if !m.active {
		m.mu.Unlock()
		return nil
	}
	ip := m.tunIPv4
	if ip == "" {
		ip = singtun.DefaultTunIPv4
	}
	haveName := m.ifName != ""
	m.mu.Unlock()

	var (
		name string
		idx  int
		err  error
	)
	if haveName {
		name, idx, err = findInterfaceByIPv4(ip)
	} else {
		name, idx, err = waitInterfaceByIPv4(ip, 20, 100*time.Millisecond)
	}
	if err != nil {
		return err
	}

	m.mu.Lock()
	if m.active {
		m.ifName = name
		m.routesApplied = true
	}
	m.mu.Unlock()
	return ensureWindowsFakeDNSRoute(idx, ip)
}

// ApplyDNS 把系统解析收口到 TUN，不改物理网卡上的 DNS 地址。
func (m *Manager) ApplyDNS() error { return ensureWindowsNrpt() }

func (m *Manager) RefreshDNS() error { return nil }

func clearWindowsTunDNS(ifName string) {
	ifName = strings.TrimSpace(ifName)
	if ifName == "" {
		return
	}
	_, _ = runHidden("netsh", "interface", "ipv4", "set", "dnsservers", "name="+ifName, "source=static", "address=none", "validate=no")
}

func restoreWindowsTunDNS(ifName string) {
	ifName = strings.TrimSpace(ifName)
	if ifName == "" {
		return
	}
	_, _ = runHidden("netsh", "interface", "ipv4", "set", "dnsservers", "name="+ifName, "source=static", "address=127.0.0.1", "validate=no")
}

func (m *Manager) SuspendRoutes() error {
	m.mu.Lock()
	active := m.active
	ifName := m.ifName
	m.mu.Unlock()
	if !active {
		return nil
	}
	clearWindowsNrpt()
	clearWindowsTunDNS(ifName)
	if err := singtun.SuspendAutoRoutes(); err != nil {
		log.Printf("suspend windows auto routes: %v", err)
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.active {
		return nil
	}
	clearWindowsFakeDNSRoute()
	m.routesApplied = false
	return nil
}

// ResumeRoutes 恢复 sing-tun 自动分段路由、FakeDNS 路由、TUN DNS 与 NRPT。
// 不能补 0.0.0.0/0：那会把私网/绕行段拉回 TUN，Windows 上 ErrBypass 只会回 RST。
func (m *Manager) ResumeRoutes() error {
	m.mu.Lock()
	active := m.active
	applied := m.routesApplied
	ip := m.tunIPv4
	m.mu.Unlock()
	if !active || applied {
		return nil
	}
	if ip == "" {
		ip = singtun.DefaultTunIPv4
	}
	name, idx, err := findInterfaceByIPv4(ip)
	if err != nil {
		return err
	}
	if err := singtun.ResumeAutoRoutes(); err != nil {
		return err
	}
	if err := ensureWindowsFakeDNSRoute(idx, ip); err != nil {
		return err
	}
	restoreWindowsTunDNS(name)
	if err := ensureWindowsNrpt(); err != nil {
		return err
	}
	m.mu.Lock()
	if m.active {
		m.ifName = name
		m.routesApplied = true
	}
	m.mu.Unlock()
	return nil
}

func (m *Manager) PrepareConfigs(rawConfigs []string) error {
	if userOptedOut() {
		return nil
	}
	for _, raw := range rawConfigs {
		if HasTUNService(raw) {
			return m.EnableFromConfig(raw)
		}
	}
	return nil
}

func (m *Manager) Cleanup() error { return m.Disable() }
