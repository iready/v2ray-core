//go:build darwin

package tunctl

import (
	"log"
	"net"
	"strings"
	"sync"
	"time"

	"github.com/v2fly/v2ray-core/v5/app/dns"
	"github.com/v2fly/v2ray-core/v5/app/tun/singtun"
)

const gatewayReconcileDelay = time.Second

var (
	gwWatchMu    sync.Mutex
	gwWatchUnreg func()
	gwWatchTimer *time.Timer
	gwWatchGen   uint64
	gwApplied    string
)

func startGatewayWatch() {
	stopGatewayWatch()
	unreg, err := singtun.RegisterNetworkUpdate(scheduleGatewayReconcile)
	if err != nil {
		log.Printf("gateway watch: %v", err)
		notifyAnomalyOnce(anomalyGatewayWatch, "没有监听到路由变化，换网络后绕行可能仍走旧网关")
		return
	}
	clearAnomaly(anomalyGatewayWatch)
	gwWatchMu.Lock()
	gwWatchUnreg = unreg
	gwWatchMu.Unlock()
}

func stopGatewayWatch() {
	gwWatchMu.Lock()
	unreg := gwWatchUnreg
	gwWatchUnreg = nil
	gwWatchGen++
	if gwWatchTimer != nil {
		gwWatchTimer.Stop()
		gwWatchTimer = nil
	}
	gwApplied = ""
	gwWatchMu.Unlock()
	if unreg != nil {
		unreg()
	}
}

func isExternalVPNIfaceName(name string) bool {
	lower := strings.ToLower(strings.TrimSpace(name))
	for _, prefix := range []string{"utun", "tun", "tap", "ipsec", "wg"} {
		if strings.HasPrefix(lower, prefix) {
			return true
		}
	}
	return false
}

// detectExternalVPNIface 检测是否存在除本机 ownIfName 以外且正在接管全局路由（default / /1 / /2）的活跃 VPN 隧道口。
// 仅推送内网分流网段（Split Tunnel，如 /8、/16、/24）的外部 VPN（如公司内网 OpenVPN）不触发让出，与 v2ray TUN 共存；
// 抢占全局路由（如 OpenVPN redirect-gateway def1 写入 0/1 + 128.0/1，或其它全局 VPN）时自动让出并在断开后恢复。
func detectExternalVPNIface(ownIfName string) string {
	ownIfName = strings.TrimSpace(ownIfName)
	ifaces, err := net.Interfaces()
	if err != nil {
		return ""
	}
	candidates := make(map[string]struct{})
	var firstCandidate string
	for _, iface := range ifaces {
		if iface.Name == ownIfName {
			continue
		}
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		if !isExternalVPNIfaceName(iface.Name) {
			continue
		}
		if interfaceIPv4(iface.Name) == "" {
			continue
		}
		candidates[iface.Name] = struct{}{}
		if firstCandidate == "" {
			firstCandidate = iface.Name
		}
	}
	if len(candidates) == 0 {
		return ""
	}
	out, err := runDiagCmd(1500*time.Millisecond, "/usr/sbin/netstat", "-rn", "-f", "inet")
	if err != nil {
		return firstCandidate
	}
	return darwinExternalVPNClaimingGlobalRoute(string(out), candidates)
}

// darwinExternalVPNClaimingGlobalRoute 解析 macOS `netstat -rn -f inet`，返回抢占了全局路由（default 或前缀长度 <= 2）的外部 VPN 网卡名。
func darwinExternalVPNClaimingGlobalRoute(netstatOut string, candidates map[string]struct{}) string {
	for _, line := range strings.Split(netstatOut, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 4 {
			continue
		}
		netif := fields[3]
		if _, ok := candidates[netif]; !ok {
			continue
		}
		dest := strings.ToLower(fields[0])
		if dest == "default" {
			return netif
		}
		if p, ok := parseBSDShortIPv4Prefix(dest); ok && p.Bits() <= 2 {
			return netif
		}
	}
	return ""
}

func handleExternalVPNPresent(gen uint64, ext string) {
	if !gatewayWatchCurrent(gen) {
		return
	}
	changed, active := noteExternalVPN(ext)
	if !active {
		return
	}
	if err := defaultManager.SuspendForExternalVPN(); err != nil {
		log.Printf("外部 VPN (%s) 让出失败: %v", ext, err)
	} else if changed {
		log.Printf("检测到外部 VPN (%s)，已暂停 v2ray TUN 路由与 DNS", ext)
	}
	logHijackTransition(liveHijackInputs())
}

func scheduleGatewayReconcile() {
	gwWatchMu.Lock()
	if gwWatchUnreg == nil {
		gwWatchMu.Unlock()
		return
	}
	gen := gwWatchGen
	if gwWatchTimer == nil {
		gwWatchTimer = time.AfterFunc(gatewayReconcileDelay, func() { reconcileGateway(gen) })
	} else {
		gwWatchTimer.Reset(gatewayReconcileDelay)
	}
	gwWatchMu.Unlock()

	// 外部 VPN（如 OpenVPN）刚拉起 utun 时须立即让出冲突路由，不能等 1 秒去抖，否则 OpenVPN route add 会因 File exists 失败。
	if ext := detectExternalVPNIface(defaultManager.IfName()); ext != "" && !isExternalVPNActive() {
		go handleExternalVPNPresent(gen, ext)
	}
}

func gatewayWatchCurrent(gen uint64) bool {
	gwWatchMu.Lock()
	defer gwWatchMu.Unlock()
	return gen == gwWatchGen && gwWatchUnreg != nil
}

func reconcileGateway(gen uint64) {
	if !gatewayWatchCurrent(gen) {
		return
	}
	if ext := detectExternalVPNIface(defaultManager.IfName()); ext != "" {
		handleExternalVPNPresent(gen, ext)
		return
	}
	wasExternalVPN := isExternalVPNActive()
	noteExternalVPN("")

	gw, src, iface, err := darwinDefaultPhysicalEndpoint()
	if !gatewayWatchCurrent(gen) {
		return
	}
	if err != nil || gw == "" {
		noteGatewayAbsent()
		_ = syncHijack()
		return
	}
	if iface != "" && BindInterfaceAuto() && !isVirtualBindIfaceName(iface) && getDialBindIface() != iface {
		setDialBindIface(iface)
		syncAutoBindSnap(iface)
	}
	key := attachmentKey(gw, src)
	if wasExternalVPN {
		gwWatchMu.Lock()
		gwApplied = key
		gwWatchMu.Unlock()
		noteGateway(key)
		if hijackWanted(liveHijackInputs()) {
			if err := defaultManager.ResumeFromExternalVPN(); err != nil {
				log.Printf("外部 VPN 断开后恢复 TUN 失败: %v", err)
			} else {
				dns.ResetLocalDoH()
				log.Printf("外部 VPN 已断开，已恢复 v2ray TUN 路由与 DNS")
			}
		}
		logHijackTransition(liveHijackInputs())
		return
	}
	gwWatchMu.Lock()
	changed := key != gwApplied
	prev := gwApplied
	if changed {
		gwApplied = key
	}
	gwWatchMu.Unlock()
	if changed {
		if err := defaultManager.RefreshBypass(); err != nil {
			gwWatchMu.Lock()
			if gwApplied == key {
				gwApplied = prev
			}
			gwWatchMu.Unlock()
			log.Printf("refresh bypass gateway: %v", err)
			notifyAnomalyOnce(anomalyBypassRefresh, "绕行下一跳没有改到当前网关")
			return
		}
		defaultManager.resetDynamicBypassHosts()
		clearAnomaly(anomalyBypassRefresh)
		if !gatewayWatchCurrent(gen) {
			return
		}
		dns.ResetLocalDoH()
		log.Printf("绕行改到 %s", key)
	} else {
		// 网关未变时也补装可能被外部 VPN（如 OpenVPN 断开）删除的绕行条目。
		if err := defaultManager.RefreshBypass(); err != nil {
			log.Printf("ensure bypass routes: %v", err)
		}
	}
	if !gatewayWatchCurrent(gen) {
		return
	}
	noteGateway(key)
	_ = syncHijack()
	if !gatewayWatchCurrent(gen) {
		return
	}
	if hijackWanted(liveHijackInputs()) {
		// OpenVPN 等外部 VPN 断开时会删除共享的 0.0.0.0/1、128.0.0.0/1 路由并重置系统 DNS；
		// Manager.routesApplied 仍为 true，须主动向 Helper 补装缺失路由与 DNS。
		if err := defaultManager.EnsureRoutes(); err != nil {
			log.Printf("ensure tun routes: %v", err)
		}
		if err := defaultManager.EnsureDNS(); err != nil {
			log.Printf("ensure tun dns: %v", err)
		}
	}
}

// ForceWakeReconcile 在系统从休眠唤醒后强制刷新本地网络状态：
// 即便连回同一 Wi-Fi（网关与 IP 未变），也重置 DoH 连接池并补装绕行、TUN 路由与系统 DNS。
func ForceWakeReconcile() {
	if ext := detectExternalVPNIface(defaultManager.IfName()); ext != "" {
		log.Printf("phase=system_wake_reconcile skipped=external_vpn(%s)", ext)
		return
	}
	log.Printf("phase=system_wake_reconcile result=begin")
	dns.ResetLocalDoH()
	if err := defaultManager.RefreshBypass(); err != nil {
		log.Printf("wake refresh bypass: %v", err)
	}
	if hijackWanted(liveHijackInputs()) {
		if err := defaultManager.EnsureRoutes(); err != nil {
			log.Printf("wake ensure tun routes: %v", err)
		}
		if err := defaultManager.EnsureDNS(); err != nil {
			log.Printf("wake ensure tun dns: %v", err)
		}
		flushDarwinDNSCache()
	}
	log.Printf("phase=system_wake_reconcile result=done")
}
