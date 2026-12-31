package localadmin

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"runtime"
	"strings"
	"time"

	"github.com/v2fly/v2ray-core/v5/app/tun/singtun"
	"github.com/v2fly/v2ray-core/v5/main/z/rvstore"
	"github.com/v2fly/v2ray-core/v5/main/z/tunctl"
)

func effectiveTunAddress(snap StatusSnapshot, ownerRaw string) (ipv4 string, prefix int, ifName string) {
	if strings.TrimSpace(ownerRaw) != "" {
		params := tunctl.ParseTUNParams(ownerRaw)
		if ip4, p := params.FirstInet4(); ip4 != "" {
			ifName = snap.TunIfName
			if ifName == "" {
				ifName = params.Name
			}
			return ip4, p, ifName
		}
	}
	return singtun.DefaultTunIPv4, singtun.DefaultTunPrefix, snap.TunIfName
}

func checkTunConfigAndRules(snap StatusSnapshot, profile rvstore.TunProfile, ownerRaw string) DiagnoseCheck {
	ch := DiagnoseCheck{
		ID:      "tun_config_rules",
		Section: "TUN",
		Title:   "TUN 配置与规则",
	}
	rules := tunctl.InspectProxyRules(ownerRaw)
	plan := tunctl.BuildPlatformPlanForOwner(profile, snap.Addr, ownerRaw)
	bypassRocket := true
	if profile.BypassRocketServer != nil {
		bypassRocket = *profile.BypassRocketServer
	}
	bypassLAN := true
	if profile.BypassLAN != nil {
		bypassLAN = *profile.BypassLAN
	}
	bypassLoopback := true
	if profile.BypassLoopback != nil {
		bypassLoopback = *profile.BypassLoopback
	}

	details := []string{
		fmt.Sprintf("profile: use=%v owner=%q bind=%q cn_dns=%v remote_dns=%q bypass(rocket=%v,lan=%v,lo=%v)",
			profile.Use, profile.TunOwnerKey, profile.BindInterface,
			profile.EffectiveCNResolvers(), profile.EffectiveRemoteResolver(),
			bypassRocket, bypassLAN, bypassLoopback),
	}
	if len(profile.ExtraBypassHosts) > 0 {
		details = append(details, fmt.Sprintf("extra_bypass: %v", profile.ExtraBypassHosts))
	}
	if len(profile.FakeDNSDomains) > 0 {
		details = append(details, fmt.Sprintf("fakedns_domains: %v", profile.FakeDNSDomains))
	}
	if strings.TrimSpace(ownerRaw) != "" {
		params := tunctl.ParseTUNParams(ownerRaw)
		ip4, p := params.FirstInet4()
		details = append(details, fmt.Sprintf("tun_service: has_tun=%v tag=%q name=%q mtu=%d route_mode=%q inet4=%s/%d",
			rules.HasTUNService, rules.TunTag, params.Name, params.MTU, params.RouteMode, ip4, p))
		details = append(details, fmt.Sprintf("proxy_rules: valid=%v domains=%d geosites=%v has_geoip=%v catch_all=%v",
			rules.Valid, rules.DomainCount, rules.Geosites, rules.HasGeoIP, rules.HasCatchAll))
	} else {
		details = append(details, "tun_service: 无活跃 TUN 实例原始配置")
	}
	details = append(details, fmt.Sprintf("bypass_plan: hosts=%d networks=%v excludes=%d physical_dns=%v",
		len(plan.Bypass.Hosts), plan.Bypass.Networks, len(plan.Bypass.RouteExcludes), plan.Bypass.PhysicalDNS))
	ch.Details = details

	if snap.TunLocalUse && strings.TrimSpace(ownerRaw) != "" && !rules.Valid {
		ch.OK = false
		ch.Level = "fail"
		ch.Detail = "TUN 代理规则为空，无法启用"
		ch.Hint = "在 routing.rules 中配置指向代理出站的规则"
		return ch
	}
	modeDesc := "未启用"
	if snap.TunLocalUse {
		if rules.HasCatchAll {
			modeDesc = "白名单/兜底代理"
		} else if rules.HasGeoIP {
			modeDesc = "Bypass-CN"
		} else if rules.Valid {
			modeDesc = fmt.Sprintf("域名列表(%d 项)", rules.DomainCount)
		} else {
			modeDesc = "未生效"
		}
	}
	ch.OK = true
	ch.Level = "ok"
	ch.Detail = fmt.Sprintf("%s · 绕行主机 %d · 物理 DNS %v", modeDesc, len(plan.Bypass.Hosts), plan.Bypass.PhysicalDNS)
	return ch
}

func checkTunDataplane(snap StatusSnapshot) DiagnoseCheck {
	ch := DiagnoseCheck{
		ID:      "tun_dataplane",
		Section: "TUN",
		Title:   "TUN 状态机与流量",
	}
	hj := tunctl.InspectHijackState()
	up := singtun.UploadBytes.Load()
	down := singtun.DownloadBytes.Load()
	liveTCP := singtun.LiveTCP.Load()
	proxyList := singtun.ProxyListModeEnabled()

	ch.Details = []string{
		fmt.Sprintf("hijack_fsm: enabled=%v wanted=%v paused=%q iface_gone=%v cn_outage=%v external_vpn=%v(%q)",
			hj.Enabled, hj.Wanted, hj.Paused, hj.IfaceGone, hj.CNOutage, hj.ExternalVPN, hj.ExternalVPNName),
		fmt.Sprintf("gateways: physical=%q outage_probed=%q", hj.PhysicalGateway, hj.CNOutageGateway),
		fmt.Sprintf("dataplane: if=%q proxy_list_mode=%v live_tcp=%d upload=%dB download=%dB",
			snap.TunIfName, proxyList, liveTCP, up, down),
	}

	if snap.TunHijack && up > 0 && down == 0 {
		ch.OK = true
		ch.Level = "warn"
		ch.Detail = fmt.Sprintf("上行 %dB / 下行 0B（live_tcp=%d）", up, liveTCP)
		ch.Hint = "有去无回，检查路由回环、出站绑网卡与节点连通性"
		return ch
	}
	if snap.TunLocalUse && !hj.Wanted {
		ch.OK = true
		ch.Level = "warn"
		zh := tunctl.HijackPausedZH(hj.Paused)
		if zh == "" {
			zh = hj.Paused
		}
		ch.Detail = fmt.Sprintf("劫持未激活：%s（up=%dB down=%dB）", zh, up, down)
		return ch
	}
	ch.OK = true
	ch.Level = "ok"
	ch.Detail = fmt.Sprintf("proxy_list=%v · live_tcp=%d · up=%dB / down=%dB", proxyList, liveTCP, up, down)
	return ch
}

func checkTunOSInterfaces(snap StatusSnapshot, osDiag tunctl.TunDiagSnapshot, tunIPv4 string, tunPrefix int) DiagnoseCheck {
	ch := DiagnoseCheck{
		ID:      "tun_os_ifaces",
		Section: "网络与路由",
		Title:   "网卡与网段冲突",
	}
	details := make([]string, 0, len(osDiag.Interfaces)+3)
	for _, ifc := range osDiag.Interfaces {
		details = append(details, fmt.Sprintf("%s (idx=%d mtu=%d up=%v tun=%v virt=%v) v4=%v v6=%v dns=%v",
			ifc.Name, ifc.Index, ifc.MTU, ifc.Up, ifc.IsTUN, ifc.IsVirtual, ifc.IPv4s, ifc.IPv6s, ifc.DNS))
	}
	if len(osDiag.SubnetConflicts) > 0 {
		details = append(details, "subnet_conflicts: "+strings.Join(osDiag.SubnetConflicts, "; "))
	}
	if len(osDiag.CompetingVPNs) > 0 {
		details = append(details, "competing_vpns: "+strings.Join(osDiag.CompetingVPNs, "; "))
	}
	ch.Details = details

	if len(osDiag.SubnetConflicts) > 0 {
		ch.OK = false
		ch.Level = "fail"
		ch.Detail = "网段冲突：" + strings.Join(osDiag.SubnetConflicts, "; ")
		ch.Hint = "在 TUN 页修改为不重叠的 CGNAT 网段"
		return ch
	}
	if snap.TunHijack && !osDiag.TunInterfaceFound {
		ch.OK = false
		ch.Level = "fail"
		ch.Detail = fmt.Sprintf("未找到活跃 TUN 网卡（期望 %s/%d %q）", tunIPv4, tunPrefix, snap.TunIfName)
		ch.Hint = "虚拟网卡未创建或已断开，重开 TUN"
		return ch
	}
	if len(osDiag.CompetingVPNs) > 0 {
		ch.OK = true
		ch.Level = "warn"
		ch.Detail = "检测到其它虚拟/VPN 网卡：" + strings.Join(osDiag.CompetingVPNs, "; ")
		ch.Hint = "多 VPN 并行易引发路由或 DNS 冲突"
		return ch
	}
	if snap.TunHijack && osDiag.HasGlobalIPv6 {
		ch.OK = true
		ch.Level = "warn"
		ch.Detail = fmt.Sprintf("TUN 在线 (%s %v)，本机含公网 IPv6", osDiag.TunInterfaceName, osDiag.TunInterfaceAddrs)
		ch.Hint = "双栈应用可能优先走 IPv6 绕过仅 IPv4 的 TUN"
		return ch
	}
	ch.OK = true
	ch.Level = "ok"
	if osDiag.TunInterfaceFound {
		ch.Detail = fmt.Sprintf("TUN 在线 (%s %v)", osDiag.TunInterfaceName, osDiag.TunInterfaceAddrs)
	} else {
		ch.Detail = fmt.Sprintf("活跃接口 %d 个，无网段冲突", len(osDiag.Interfaces))
	}
	return ch
}

func checkProcessPriority(osDiag tunctl.TunDiagSnapshot) DiagnoseCheck {
	ch := DiagnoseCheck{
		ID:      "process_priority",
		Section: "基础",
		Title:   "进程调度优先级",
	}
	if osDiag.ProcessPriorityLow {
		ch.OK = true
		ch.Level = "warn"
		ch.Detail = fmt.Sprintf("%s（偏低）", osDiag.ProcessPriority)
		ch.Hint = "高 CPU 负载时可能引发 TUN/DNS 整体卡顿；重启新版 rocket 或在任务管理器调为高优先级"
		return ch
	}
	ch.OK = true
	ch.Level = "ok"
	ch.Detail = osDiag.ProcessPriority
	return ch
}

func checkTunOSRoutes(snap StatusSnapshot, osDiag tunctl.TunDiagSnapshot) DiagnoseCheck {
	ch := DiagnoseCheck{
		ID:      "os_routes",
		Section: "网络与路由",
		Title:   "OS 关键路由",
	}
	var details []string
	details = append(details, osDiag.IPv4KeyRoutes...)
	for _, r := range osDiag.IPv6DefaultRoutes {
		details = append(details, "[v6] "+r)
	}
	details = append(details, osDiag.OSNotes...)
	ch.Details = details

	if snap.TunHijack && !osDiag.FakeDNSRoutePresent {
		ch.OK = false
		ch.Level = "fail"
		ch.Detail = fmt.Sprintf("缺少 198.18.0.0/15 FakeDNS 路由（关键路由 %d 条）", len(osDiag.IPv4KeyRoutes))
		ch.Hint = "重开 TUN 或提权重启以恢复 FakeDNS 路由"
		return ch
	}
	if snap.TunHijack && len(osDiag.IPv4KeyRoutes) == 0 {
		ch.OK = true
		ch.Level = "warn"
		ch.Detail = "未读取到 IPv4 关键路由"
		ch.Hint = "检查系统路由查询权限与 OSNotes"
		return ch
	}
	ch.OK = true
	ch.Level = "ok"
	ch.Detail = fmt.Sprintf("IPv4 路由 %d 条 · FakeDNS=%v · IPv6 默认 %d 条",
		len(osDiag.IPv4KeyRoutes), osDiag.FakeDNSRoutePresent, len(osDiag.IPv6DefaultRoutes))
	return ch
}

func checkOSDNSTakeover(snap StatusSnapshot, osDiag tunctl.TunDiagSnapshot) DiagnoseCheck {
	ch := DiagnoseCheck{
		ID:      "os_dns_takeover",
		Section: "DNS",
		Title:   "系统 DNS 接管",
	}
	var details []string
	if osDiag.HelperStatus != "" {
		details = append(details, "权限: "+osDiag.HelperStatus)
	}
	details = append(details, osDiag.OSDNSTakeover...)
	ch.Details = details

	if runtime.GOOS == "windows" {
		hasRocketNRPT := false
		otherNRPT := 0
		for _, line := range osDiag.OSDNSTakeover {
			if strings.Contains(line, `comment="rocket-tun"`) {
				hasRocketNRPT = true
			} else {
				otherNRPT++
			}
		}
		if snap.TunHijack && !hasRocketNRPT {
			ch.OK = false
			ch.Level = "fail"
			ch.Detail = "缺少 rocket-tun NRPT 规则"
			ch.Hint = "提权重启或重开 TUN 写入 NRPT"
			return ch
		}
		if snap.TunHijack && otherNRPT > 0 {
			ch.OK = true
			ch.Level = "warn"
			ch.Detail = fmt.Sprintf("rocket-tun NRPT 已生效，另有 %d 条 NRPT 规则", otherNRPT)
			return ch
		}
		ch.OK = true
		ch.Level = "ok"
		ch.Detail = fmt.Sprintf("NRPT %d 条（rocket-tun=%v）", len(osDiag.OSDNSTakeover), hasRocketNRPT)
		return ch
	}

	joined := strings.Join(osDiag.OSDNSTakeover, "\n")
	if snap.TunHijack && !strings.Contains(joined, "127.0.0.1") && !strings.Contains(joined, singtun.DefaultTunIPv4) {
		ch.OK = true
		ch.Level = "warn"
		ch.Detail = "系统 DNS 未指向 127.0.0.1 或 TUN 地址"
		ch.Hint = "检查提权自启状态（root LaunchDaemon）或 /etc/resolv.conf"
		return ch
	}
	ch.OK = true
	ch.Level = "ok"
	ch.Detail = fmt.Sprintf("解析配置 %d 条", len(osDiag.OSDNSTakeover))
	return ch
}

func checkSystemProxyConflict(osDiag tunctl.TunDiagSnapshot) DiagnoseCheck {
	ch := DiagnoseCheck{
		ID:      "sys_proxy",
		Section: "网络与路由",
		Title:   "系统与环境代理",
	}
	var details []string
	if osDiag.SystemProxy.Server != "" {
		details = append(details, "os_proxy_server="+osDiag.SystemProxy.Server)
	}
	if osDiag.SystemProxy.PAC != "" {
		details = append(details, "os_proxy_pac="+osDiag.SystemProxy.PAC)
	}
	if osDiag.SystemProxy.Bypass != "" {
		details = append(details, "os_proxy_bypass="+osDiag.SystemProxy.Bypass)
	}
	for _, env := range osDiag.SystemProxy.EnvProxies {
		details = append(details, "env: "+env)
	}
	ch.Details = details

	if osDiag.SystemProxy.Enabled || len(osDiag.SystemProxy.EnvProxies) > 0 {
		ch.OK = true
		ch.Level = "warn"
		ch.Detail = fmt.Sprintf("存在活动代理 (os=%v server=%q pac=%q env=%d)",
			osDiag.SystemProxy.Enabled, osDiag.SystemProxy.Server, osDiag.SystemProxy.PAC, len(osDiag.SystemProxy.EnvProxies))
		ch.Hint = "应用若命中系统代理或环境变量会绕开 TUN"
		return ch
	}
	ch.OK = true
	ch.Level = "ok"
	ch.Detail = "无系统代理与代理环境变量"
	return ch
}

func checkTunFakeDNS(tunOn bool, localDNS string) DiagnoseCheck {
	start := time.Now()
	ch := DiagnoseCheck{
		ID:      "tun_fakedns",
		Section: "DNS",
		Title:   "FakeDNS 分流 (" + localDNS + ")",
	}
	if !tunOn {
		ch.OK = true
		ch.Level = "ok"
		ch.Detail = "TUN 未劫持，跳过"
		return ch
	}

	gIPs, gFake, gErr := resolveHostIPsPrefer("www.google.com", localDNS, 2*time.Second)
	bIPs, bFake, bErr := resolveHostIPsPrefer("www.baidu.com", localDNS, 2*time.Second)
	ch.Elapsed = time.Since(start).Round(time.Millisecond).String()
	ch.Details = []string{
		fmt.Sprintf("www.google.com -> ips=%v fake=%v err=%v", gIPs, gFake, gErr),
		fmt.Sprintf("www.baidu.com  -> ips=%v fake=%v err=%v", bIPs, bFake, bErr),
	}

	if gErr != nil || len(gIPs) == 0 {
		ch.OK = false
		ch.Level = "fail"
		ch.Detail = fmt.Sprintf("www.google.com 解析失败：%v", gErr)
		ch.Hint = "检查本机 :53 DNS 入口与 dns-out"
		return ch
	}
	if !gFake {
		ch.OK = true
		ch.Level = "warn"
		ch.Detail = fmt.Sprintf("www.google.com 返回 %v，未命中 FakeDNS", gIPs)
		ch.Hint = "检查 DNS fakedns 规则配置"
		return ch
	}
	if bErr == nil && bFake {
		ch.OK = true
		ch.Level = "warn"
		ch.Detail = fmt.Sprintf("www.baidu.com 误命中 FakeDNS %v", bIPs)
		ch.Hint = "检查 geosite:cn 在 dns.servers 中的顺序"
		return ch
	}
	ch.OK = true
	ch.Level = "ok"
	ch.Detail = fmt.Sprintf("google=%v(FakeDNS) · baidu=%v", gIPs, bIPs)
	return ch
}

func checkSystemDNSHijack(tunOn bool, fakeDNSEnabled bool) DiagnoseCheck {
	start := time.Now()
	ch := DiagnoseCheck{
		ID:      "system_dns_hijack",
		Section: "DNS",
		Title:   "系统解析 (OS Resolver)",
	}
	if !tunOn {
		ch.OK = true
		ch.Level = "ok"
		ch.Detail = "TUN 未劫持，跳过"
		return ch
	}

	ctx, cancel := context.WithTimeout(context.Background(), 2500*time.Millisecond)
	defer cancel()
	ips, err := net.DefaultResolver.LookupHost(ctx, "www.google.com")
	ch.Elapsed = time.Since(start).Round(time.Millisecond).String()

	hasFake := false
	for _, s := range ips {
		if addr, perr := netip.ParseAddr(s); perr == nil && singtun.IsFakeDNSAddr(addr) {
			hasFake = true
			break
		}
	}
	ch.Details = []string{
		fmt.Sprintf("os_resolver(www.google.com) -> ips=%v has_fakedns=%v err=%v", ips, hasFake, err),
	}

	if err != nil {
		ch.OK = false
		ch.Level = "fail"
		ch.Detail = err.Error()
		ch.Hint = "检查 NRPT/系统 DNS 接管与本地 DNS 缓存"
		return ch
	}
	if fakeDNSEnabled && !hasFake {
		ch.OK = false
		ch.Level = "fail"
		ch.Detail = fmt.Sprintf("返回 %v，未命中 FakeDNS", ips)
		ch.Hint = "系统解析绕过了 TUN DNS，检查 NRPT、物理网卡 IPv6 DNS 或刷新缓存"
		return ch
	}
	ch.OK = true
	ch.Level = "ok"
	ch.Detail = fmt.Sprintf("%v", ips)
	return ch
}

func checkTunPTR(tunOn bool, localDNS, tunIPv4 string) DiagnoseCheck {
	start := time.Now()
	ch := DiagnoseCheck{
		ID:      "tun_ptr",
		Section: "DNS",
		Title:   "TUN PTR 反查",
	}
	if !tunOn {
		ch.OK = true
		ch.Level = "ok"
		ch.Detail = "TUN 未劫持，跳过"
		return ch
	}

	ctx, cancel := context.WithTimeout(context.Background(), 1500*time.Millisecond)
	defer cancel()
	r := &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			d := net.Dialer{Timeout: 1500 * time.Millisecond}
			return d.DialContext(ctx, "udp", localDNS)
		},
	}
	names, err := r.LookupAddr(ctx, tunIPv4)
	ch.Elapsed = time.Since(start).Round(time.Millisecond).String()

	if errors.Is(err, context.DeadlineExceeded) {
		ch.OK = true
		ch.Level = "warn"
		ch.Detail = fmt.Sprintf("PTR(%s) 超时", tunIPv4)
		return ch
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		ch.OK = true
		ch.Level = "warn"
		ch.Detail = fmt.Sprintf("PTR(%s) 超时：%v", tunIPv4, err)
		return ch
	}
	ch.OK = true
	ch.Level = "ok"
	ch.Detail = fmt.Sprintf("PTR(%s) 已响应（names=%v err=%v）", tunIPv4, names, err)
	return ch
}

func checkOutboundsAndFaults(snap StatusSnapshot) DiagnoseCheck {
	ch := DiagnoseCheck{
		ID:      "outbounds_faults",
		Section: "出站与故障",
		Title:   "出站节点与最近故障",
		OK:      true,
		Level:   "ok",
	}
	var details []string
	for _, ob := range snap.Outbounds {
		if !ob.Remote && ob.Protocol == "freedom" {
			continue
		}
		ep := ob.Address
		if ob.Port > 0 {
			ep = fmt.Sprintf("%s:%d", ob.Address, ob.Port)
		}
		details = append(details, fmt.Sprintf("outbound[%s] tag=%s proto=%s endpoint=%s net=%s sec=%s remote=%v",
			ob.ServerKey, ob.Tag, ob.Protocol, ep, ob.Network, ob.Security, ob.Remote))
	}
	limit := len(snap.Faults)
	if limit > 10 {
		limit = 10
	}
	for i := 0; i < limit; i++ {
		f := snap.Faults[i]
		details = append(details, fmt.Sprintf("fault[x%d] tag=%s dest=%s err=%s",
			f.N, f.Tag, f.Dest, truncateDiag(f.Error, 120)))
	}
	ch.Details = details
	if len(snap.Faults) > 0 {
		ch.Level = "warn"
	}
	ch.Detail = fmt.Sprintf("出站 %d 个 · 最近故障 %d 条", len(snap.Outbounds), len(snap.Faults))
	return ch
}

func checkPort53Owner(snap StatusSnapshot, osDiag tunctl.TunDiagSnapshot) DiagnoseCheck {
	ch := DiagnoseCheck{
		ID:      "dns_port53",
		Section: "DNS",
		Title:   "本机 53 端口",
		Details: osDiag.Port53Listeners,
	}
	if osDiag.Port53Conflict != "" {
		ch.OK = false
		ch.Level = "fail"
		ch.Detail = osDiag.Port53Conflict
		ch.Hint = "53 端口被其它进程占用，关闭冲突程序后重开 TUN"
		return ch
	}
	ch.OK = true
	ch.Level = "ok"
	if len(osDiag.Port53Listeners) == 0 {
		if snap.TunHijack {
			ch.Level = "warn"
			ch.Detail = "未检测到本机 53 端口监听"
		} else {
			ch.Detail = "未占用"
		}
		return ch
	}
	ch.Detail = fmt.Sprintf("监听 %d 条，无外部冲突", len(osDiag.Port53Listeners))
	return ch
}
