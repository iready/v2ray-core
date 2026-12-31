//go:build darwin

package tunctl

import (
	"fmt"
	"log"
	"net/netip"
	"strings"
	"sync"

	"golang.org/x/sys/unix"

	"github.com/v2fly/v2ray-core/v5/app/tun/singtun"
)

const maxDynamicBypassHosts = 2048

type Manager struct {
	mu                 sync.Mutex
	active             bool
	routesApplied      bool
	bypassApplied      bool
	dnsApplied         bool
	ifName             string
	tunFD              int
	tunDNSAddr         string
	bypassHosts        []string
	bypassHostSet      map[string]struct{}
	dynamicBypassHosts map[string]struct{}
	bypassNetworks     []string
	bypassGateway      string
	bypassSrc          string
	bypassPlan         BypassPlan
	routePlan          RoutePlan
	systemRoutes       []string
	dnsSnapshots       []dnsSnapshot
	dnsForwardIP       string
}

var defaultManager = &Manager{}

func Default() *Manager { return defaultManager }

func (m *Manager) HelperInstalled() bool { return IsElevated() }

type Status struct {
	Enabled         bool   `json:"enabled"`
	HelperInstalled bool   `json:"helper_installed"`
	IfName          string `json:"if_name,omitempty"`
	Error           string `json:"error,omitempty"`
}

func (m *Manager) IfName() string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.ifName
}

func (m *Manager) Status() Status {
	m.mu.Lock()
	defer m.mu.Unlock()
	st := Status{
		Enabled:         m.active && !userOptedOut(),
		HelperInstalled: IsElevated(),
		IfName:          m.ifName,
	}
	if !st.HelperInstalled {
		st.Error = "not elevated: run as root LaunchDaemon"
	}
	return st
}

func (m *Manager) SetBypassPlan(plan BypassPlan) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.bypassPlan = plan
	m.bypassHosts = append([]string(nil), plan.Hosts...)
	m.bypassHostSet = make(map[string]struct{}, len(plan.Hosts))
	for _, h := range plan.Hosts {
		if trimmed := strings.TrimSpace(h); trimmed != "" {
			m.bypassHostSet[trimmed] = struct{}{}
		}
	}
	m.dynamicBypassHosts = nil
	m.bypassNetworks = append([]string(nil), plan.Networks...)
	ApplyBypassPlatform(plan)
}

func (m *Manager) SetRoutePlan(plan RoutePlan) {
	m.mu.Lock()
	m.routePlan = plan
	m.systemRoutes = append([]string(nil), plan.SystemRoutes...)
	m.mu.Unlock()
}

func (m *Manager) replaceSystemRoutes(routes []string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.active {
		m.systemRoutes = append([]string(nil), routes...)
		return nil
	}
	if routeStringsEqual(m.systemRoutes, routes) {
		return nil
	}
	if m.routesApplied && len(m.systemRoutes) > 0 {
		if err := removeDarwinRoutes(m.ifName, m.systemRoutes); err != nil {
			return err
		}
		m.routesApplied = false
	}
	m.systemRoutes = append([]string(nil), routes...)
	if len(m.systemRoutes) == 0 {
		return nil
	}
	if err := applyDarwinRoutes(m.ifName, m.systemRoutes); err != nil {
		return err
	}
	m.routesApplied = true
	return nil
}

func (m *Manager) SetBypassHosts(hosts []string) {
	m.SetBypassPlan(BypassPlan{Hosts: hosts, RouteExcludes: singtun.DefaultRouteExcludePrefixes()})
}

func (m *Manager) ApplyBypass() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.applyBypassLocked()
}

func (m *Manager) ensureBypassHost(host string) {
	host = strings.TrimSpace(host)
	if host == "" {
		return
	}
	m.mu.Lock()
	if !m.active || m.ifName == "" || !m.bypassApplied {
		m.mu.Unlock()
		return
	}
	if _, ok := m.bypassHostSet[host]; ok {
		m.mu.Unlock()
		return
	}
	if _, ok := m.dynamicBypassHosts[host]; ok {
		m.mu.Unlock()
		return
	}
	if m.dynamicBypassHosts == nil || len(m.dynamicBypassHosts) >= maxDynamicBypassHosts {
		m.dynamicBypassHosts = make(map[string]struct{}, 64)
	}
	m.dynamicBypassHosts[host] = struct{}{}
	gateway := m.bypassGateway
	src := m.bypassSrc
	m.mu.Unlock()

	if err := applyDarwinBypassHostFast(host, gateway, src); err != nil {
		m.mu.Lock()
		delete(m.dynamicBypassHosts, host)
		m.mu.Unlock()
	}
}

func (m *Manager) resetDynamicBypassHosts() {
	m.mu.Lock()
	m.dynamicBypassHosts = nil
	m.mu.Unlock()
}

func (m *Manager) RefreshBypass() error {
	gateway, src, err := darwinDefaultEndpoint()
	if err != nil {
		return err
	}
	m.pruneDeadBypassHosts()
	m.mu.Lock()
	same := gateway == m.bypassGateway && (src == "" || src == m.bypassSrc)
	hosts := append([]string(nil), m.bypassHosts...)
	networks := append([]string(nil), m.bypassNetworks...)
	var oldDynamic []string
	oldGw := m.bypassGateway
	if !same && len(m.dynamicBypassHosts) > 0 {
		oldDynamic = mapKeys(m.dynamicBypassHosts)
		m.dynamicBypassHosts = nil
	}
	m.mu.Unlock()

	if same {
		added, err := ensureDarwinBypassPresent(hosts, networks, gateway, src)
		if err != nil {
			return err
		}
		if added > 0 {
			log.Printf("补装绕行路由 %d 条 via %s src %s", added, gateway, src)
		}
		return nil
	}
	if err := retargetDarwinBypass(hosts, networks, gateway, src); err != nil {
		return err
	}
	if len(oldDynamic) > 0 {
		go m.cleanupStaleDynamicBypassHosts(oldDynamic, oldGw)
	}
	m.mu.Lock()
	m.bypassGateway = gateway
	m.bypassSrc = src
	m.mu.Unlock()
	log.Printf("绕行 %s src %s", gateway, src)
	return nil
}

func (m *Manager) pruneDeadBypassHosts() {
	dead := pruneDeadDarwinBypassHosts()
	if len(dead) == 0 {
		return
	}
	m.mu.Lock()
	for _, host := range dead {
		delete(m.dynamicBypassHosts, host)
	}
	m.mu.Unlock()
	log.Printf("清理源地址已失效的绕行路由 %d 条", len(dead))
}

func (m *Manager) cleanupStaleDynamicBypassHosts(hosts []string, oldGateway string) {
	oldGateway = strings.TrimSpace(oldGateway)
	for _, host := range hosts {
		host = strings.TrimSpace(host)
		if host == "" {
			continue
		}
		m.mu.Lock()
		_, inStatic := m.bypassHostSet[host]
		_, inDynamic := m.dynamicBypassHosts[host]
		m.mu.Unlock()
		if inStatic || inDynamic {
			continue
		}
		removeDarwinBypassHostsWithGateway([]string{host}, oldGateway)
	}
}

func (m *Manager) applyBypassLocked() error {
	if !m.active || m.bypassApplied || m.ifName == "" {
		return nil
	}
	singtun.SetPlatform(singtun.Platform{
		FileDescriptor:        m.tunFD,
		InterfaceName:         m.ifName,
		ExternalConfiguration: true,
		BypassHosts:           append([]string(nil), m.bypassHosts...),
		RouteExcludeAddresses: append([]netip.Prefix(nil), m.bypassPlan.RouteExcludes...),
	})
	if ext := detectExternalVPNIface(m.ifName); ext != "" {
		noteExternalVPN(ext)
		log.Printf("检测到外部 VPN (%s)，跳过写入绕行路由", ext)
		return nil
	}
	if len(m.bypassHosts) == 0 && len(m.bypassNetworks) == 0 {
		m.bypassApplied = true
		return nil
	}
	if dead := pruneDeadDarwinBypassHosts(); len(dead) > 0 {
		log.Printf("清理源地址已失效的绕行路由 %d 条", len(dead))
	}
	removeDarwinBypassHosts(m.bypassHosts)
	removeDarwinBypassNetworks(m.bypassNetworks)
	if err := applyDarwinBypassHosts(m.bypassHosts); err != nil {
		return err
	}
	if err := applyDarwinBypassNetworks(m.bypassNetworks); err != nil {
		removeDarwinBypassHosts(m.bypassHosts)
		return err
	}
	if gw, src, gwErr := darwinDefaultEndpoint(); gwErr == nil {
		m.bypassGateway = gw
		m.bypassSrc = src
	}
	m.bypassApplied = true
	return nil
}

func (m *Manager) EnableFromConfig(raw string) error {
	p := ParseTUNParams(raw)
	name := p.Name
	if name == "" || name == "tun0" {
		name = "utun"
	}
	inet4, prefix := p.FirstInet4()
	return m.Enable(name, p.MTU, inet4, prefix)
}

func (m *Manager) Enable(name string, mtu uint32, inet4 string, prefix int) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.active {
		return nil
	}
	if !IsElevated() {
		return fmt.Errorf("rocket 需要以 root 提权运行才能开启 TUN")
	}
	if name == "" {
		name = "utun"
	}
	if mtu == 0 {
		mtu = 1500
	}
	if inet4 == "" {
		inet4 = singtun.DefaultTunIPv4
	}
	if prefix <= 0 {
		prefix = singtun.DefaultTunPrefix
	}
	fd, ifName, err := openUTun(name)
	if err != nil {
		return err
	}
	_ = setDarwinMTU(ifName, int(mtu))
	if err := assignDarwinInterfaceIP(ifName, inet4, prefix); err != nil {
		_ = closeFD(fd)
		return err
	}
	m.tunFD = fd
	m.ifName = ifName
	m.tunDNSAddr = inet4
	m.active = true
	m.routesApplied = false
	m.bypassApplied = false
	m.dnsApplied = false
	return m.applyBypassLocked()
}

func (m *Manager) applySystemDNSLocked(addr string) error {
	if len(m.dnsSnapshots) > 0 {
		_ = restoreDarwinSystemDNS(m.dnsSnapshots)
		m.dnsSnapshots = nil
	}
	snapshots, err := applyDarwinSystemDNS(addr)
	if err != nil {
		return err
	}
	if err := startDarwinDNSForward(m.ifName); err != nil {
		_ = restoreDarwinSystemDNS(snapshots)
		return err
	}
	m.dnsSnapshots = snapshots
	m.dnsForwardIP = addr
	flushDarwinDNSCache()
	return nil
}

func (m *Manager) restoreSystemDNSLocked() error {
	snapshots := append([]dnsSnapshot(nil), m.dnsSnapshots...)
	m.dnsSnapshots = nil
	m.dnsForwardIP = ""
	stopDarwinDNSForward()
	if len(snapshots) > 0 {
		if err := restoreDarwinSystemDNS(snapshots); err != nil {
			return err
		}
		flushDarwinDNSCache()
		return nil
	}
	_, err := RepairStaleTUNDNS(singtun.DefaultTunIPv4)
	return err
}

func (m *Manager) ApplyDNS() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.active {
		return nil
	}
	if ext := detectExternalVPNIface(m.ifName); ext != "" {
		noteExternalVPN(ext)
		log.Printf("检测到外部 VPN (%s)，跳过接管系统 DNS", ext)
		return nil
	}
	if err := m.applySystemDNSLocked(singtun.DarwinDNSForwardIP); err != nil {
		return err
	}
	m.dnsApplied = true
	return nil
}

// RefreshDNS 重新应用系统 DNS 并重启本地 :53 转发（转发协程异常退出后可恢复）。
func (m *Manager) RefreshDNS() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.active {
		return nil
	}
	return m.applySystemDNSLocked(singtun.DarwinDNSForwardIP)
}

// EnsureDNS 检查系统 DNS 是否被外部 VPN 断开时重置，若是且本机 utun 仍拥有路由则补设（不覆盖原始快照）。
func (m *Manager) EnsureDNS() error {
	m.mu.Lock()
	active := m.active
	dnsApplied := m.dnsApplied
	ifName := m.ifName
	addr := m.dnsForwardIP
	routes := append([]string(nil), m.systemRoutes...)
	m.mu.Unlock()
	if !active || !dnsApplied || ifName == "" || addr == "" || !darwinRoutesOwnedBy(ifName, routes) {
		return nil
	}
	n, err := ensureDarwinSystemDNS(addr)
	if err != nil {
		return err
	}
	if n > 0 {
		log.Printf("恢复系统 DNS %s (%d 个网络服务)", addr, n)
	}
	return nil
}

// EnsureRoutes 补装被外部 VPN（如 OpenVPN 断开）删掉的 TUN 路由；
// 若路由仍存在（如外部 VPN 正在使用 0/1），遇 File exists 会跳过，不抢占。
func (m *Manager) EnsureRoutes() error {
	m.mu.Lock()
	active := m.active
	applied := m.routesApplied
	ifName := m.ifName
	routes := append([]string(nil), m.systemRoutes...)
	m.mu.Unlock()
	if !active || !applied || ifName == "" || len(routes) == 0 {
		return nil
	}
	added, err := applyDarwinRoutesCount(ifName, routes)
	if err != nil {
		return err
	}
	if added > 0 {
		log.Printf("恢复 TUN 路由 %s (%d 条)", ifName, added)
	}
	return nil
}

func (m *Manager) ApplyRoutes() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.installRoutesLocked()
}

func (m *Manager) SuspendRoutes() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.active || !m.routesApplied {
		return nil
	}
	if m.ifName != "" && len(m.systemRoutes) > 0 {
		if err := removeDarwinRoutes(m.ifName, m.systemRoutes); err != nil {
			return err
		}
	}
	m.routesApplied = false
	return nil
}

func (m *Manager) ResumeRoutes() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.installRoutesLocked()
}

// SuspendForExternalVPN 在检测到外部 VPN（如 OpenVPN）上线时，让出冲突的 TUN 路由、绕行路由和系统 DNS，保留 utun fd 以便断开后无感恢复。
func (m *Manager) SuspendForExternalVPN() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.active {
		return nil
	}
	var first error
	if m.routesApplied && m.ifName != "" && len(m.systemRoutes) > 0 {
		if err := removeDarwinRoutes(m.ifName, m.systemRoutes); err != nil && first == nil {
			first = err
		} else {
			m.routesApplied = false
		}
	}
	if m.bypassApplied {
		if len(m.bypassHosts) > 0 {
			removeDarwinBypassHostsWithGateway(m.bypassHosts, m.bypassGateway)
		}
		if len(m.dynamicBypassHosts) > 0 {
			removeDarwinBypassHostsWithGateway(mapKeys(m.dynamicBypassHosts), m.bypassGateway)
		}
		if len(m.bypassNetworks) > 0 {
			removeDarwinBypassNetworksWithGateway(m.bypassNetworks, m.bypassGateway)
		}
		m.bypassApplied = false
		m.dynamicBypassHosts = nil
	}
	if m.dnsApplied {
		if err := m.restoreSystemDNSLocked(); err != nil && first == nil {
			first = err
		} else {
			m.dnsApplied = false
		}
	}
	return first
}

// ResumeFromExternalVPN 在外部 VPN 断开后，按顺序恢复绕行路由、TUN 捕获路由和系统 DNS。
func (m *Manager) ResumeFromExternalVPN() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.active {
		return nil
	}
	if err := m.applyBypassLocked(); err != nil {
		return err
	}
	if err := m.installRoutesLocked(); err != nil {
		return err
	}
	if !m.dnsApplied {
		if err := m.applySystemDNSLocked(singtun.DarwinDNSForwardIP); err != nil {
			return err
		}
		m.dnsApplied = true
	}
	return nil
}

// installRoutesLocked 把当前系统路由写进内核。名单还空着就不记「已写入」，避免恢复先跑一步把后续写入吃掉。
func (m *Manager) installRoutesLocked() error {
	if !m.active || m.routesApplied || m.ifName == "" {
		return nil
	}
	if ext := detectExternalVPNIface(m.ifName); ext != "" {
		noteExternalVPN(ext)
		log.Printf("检测到外部 VPN (%s)，暂不写入 TUN 路由", ext)
		return nil
	}
	if len(m.systemRoutes) == 0 {
		return nil
	}
	if err := applyDarwinRoutes(m.ifName, m.systemRoutes); err != nil {
		return err
	}
	m.routesApplied = true
	log.Printf("TUN 路由 %s: %s", m.ifName, strings.Join(m.systemRoutes, " "))
	return nil
}

func (m *Manager) Disable() error {
	m.mu.Lock()
	_ = m.restoreSystemDNSLocked()
	if len(m.bypassHosts) > 0 {
		removeDarwinBypassHosts(m.bypassHosts)
	}
	if len(m.dynamicBypassHosts) > 0 {
		removeDarwinBypassHosts(mapKeys(m.dynamicBypassHosts))
	}
	if len(m.bypassNetworks) > 0 {
		removeDarwinBypassNetworks(m.bypassNetworks)
	}
	if m.ifName != "" && len(m.systemRoutes) > 0 {
		_ = removeDarwinRoutes(m.ifName, m.systemRoutes)
	}
	if m.tunFD > 0 {
		_ = unix.Close(m.tunFD)
	}
	singtun.ResetPlatform()
	singtun.ClearBypassDecisionCache()
	m.tunFD = 0
	m.ifName = ""
	m.active = false
	m.routesApplied = false
	m.bypassApplied = false
	m.dnsApplied = false
	m.bypassHosts = nil
	m.bypassHostSet = nil
	m.dynamicBypassHosts = nil
	m.bypassNetworks = nil
	m.bypassGateway = ""
	m.bypassSrc = ""
	m.systemRoutes = nil
	m.tunDNSAddr = ""
	m.mu.Unlock()
	_ = RepairStaleSystemDNS()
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

func (m *Manager) Cleanup() error {
	if err := m.Disable(); err != nil {
		return err
	}
	return RepairStaleSystemDNS()
}

func mapKeys(m map[string]struct{}) []string {
	if len(m) == 0 {
		return nil
	}
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	return out
}
