//go:build windows

package tunctl

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/v2fly/v2ray-core/v5/main/z/winutil"
	"golang.org/x/sys/windows/registry"
)

func staleLoopbackDNSInterfaces() []string {
	var out []string
	for _, iface := range ListBindInterfaceCandidates() {
		servers, err := interfaceDNSServers(iface)
		if err != nil || len(servers) == 0 {
			continue
		}
		onlyLoopback := true
		for _, s := range servers {
			if s != "127.0.0.1" && s != "::1" {
				onlyLoopback = false
				break
			}
		}
		if onlyLoopback {
			out = append(out, iface)
		}
	}
	return out
}

func runHiddenTimeout(timeout time.Duration, name string, args ...string) ([]byte, error) {
	if !filepath.IsAbs(name) && !strings.ContainsAny(name, `/\`) {
		name = winutil.System32(name)
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: createNoWindow}
	return cmd.CombinedOutput()
}

func collectPlatformTunDiag(tunIPv4 string, snap *TunDiagSnapshot) {
	var (
		wg          sync.WaitGroup
		nrptRules   []string
		nrptNotes   []string
		sysProxy    SystemProxyDiag
		routes4     []string
		routes6     []string
		route4Note  string
		fakePresent bool
		port53      []port53Entry
	)

	// 1. 物理网卡 DNS（并发采集非虚拟且 UP 的接口）
	for i := range snap.Interfaces {
		ifc := &snap.Interfaces[i]
		if !ifc.Up || ifc.IsVirtual || ifc.IsTUN {
			continue
		}
		wg.Add(1)
		go func(target *InterfaceDiag) {
			defer wg.Done()
			if servers, err := interfaceDNSServers(target.Name); err == nil && len(servers) > 0 {
				target.DNS = servers
			}
		}(ifc)
	}

	// 2. Windows NRPT 规则
	wg.Add(1)
	go func() {
		defer wg.Done()
		nrptRules = collectWindowsNRPT(&nrptNotes)
	}()

	// 3. Windows 系统代理设置
	wg.Add(1)
	go func() {
		defer wg.Done()
		collectWindowsSystemProxy(&sysProxy)
	}()

	// 4. IPv4 / IPv6 关键路由表
	wg.Add(1)
	go func() {
		defer wg.Done()
		if out4, err := runHiddenTimeout(2500*time.Millisecond, "route", "print", "-4"); err == nil {
			for _, line := range strings.Split(string(out4), "\n") {
				trimmed := strings.TrimSpace(line)
				if isFakeDNSRouteLine(trimmed) {
					fakePresent = true
				}
				if isKeyIPv4RouteLine(trimmed, tunIPv4) && len(routes4) < 24 {
					routes4 = append(routes4, strings.Join(strings.Fields(trimmed), " "))
				}
			}
		} else {
			route4Note = "route print -4: " + err.Error()
		}
	}()

	wg.Add(1)
	go func() {
		defer wg.Done()
		if out6, err := runHiddenTimeout(2*time.Second, "route", "print", "-6"); err == nil {
			for _, line := range strings.Split(string(out6), "\n") {
				trimmed := strings.TrimSpace(line)
				if isKeyIPv6RouteLine(trimmed) && len(routes6) < 12 {
					routes6 = append(routes6, strings.Join(strings.Fields(trimmed), " "))
				}
			}
		}
	}()

	// 5. 本机 53 端口监听检查
	wg.Add(1)
	go func() {
		defer wg.Done()
		port53 = collectWindowsPort53()
	}()

	wg.Wait()

	snap.OSDNSTakeover = nrptRules
	snap.OSNotes = append(snap.OSNotes, nrptNotes...)
	snap.ProcessPriority, snap.ProcessPriorityLow, _ = CurrentProcessPriority()
	if route4Note != "" {
		snap.OSNotes = append(snap.OSNotes, route4Note)
	}
	if sysProxy.Enabled || sysProxy.Server != "" || sysProxy.PAC != "" || sysProxy.Bypass != "" {
		envProxies := snap.SystemProxy.EnvProxies
		snap.SystemProxy = sysProxy
		snap.SystemProxy.EnvProxies = envProxies
	}
	snap.FakeDNSRoutePresent = fakePresent
	snap.IPv4KeyRoutes = routes4
	snap.IPv6DefaultRoutes = routes6
	snap.Port53Listeners = formatPort53Entries(port53)
	snap.Port53Conflict = findPort53Conflict(port53, os.Getpid())
}

func collectWindowsPort53() []port53Entry {
	out, err := runHiddenTimeout(2*time.Second, "netstat", "-ano")
	if err != nil {
		return nil
	}
	var entries []port53Entry
	seen := make(map[string]struct{})
	pids := make(map[int]string)
	for _, line := range strings.Split(string(out), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 4 {
			continue
		}
		proto := strings.ToUpper(fields[0])
		localAddr := fields[1]
		if !isPort53BindAddr(localAddr) {
			continue
		}
		var pid int
		switch proto {
		case "TCP":
			if len(fields) < 5 || !strings.EqualFold(fields[3], "LISTENING") {
				continue
			}
			pid = parsePort53Int(fields[4])
		case "UDP":
			pid = parsePort53Int(fields[3])
		default:
			continue
		}
		if pid <= 0 {
			continue
		}
		key := fmt.Sprintf("%s|%s|%d", proto, localAddr, pid)
		if _, ok := seen[key]; ok {
			continue
		}
		seen[key] = struct{}{}
		entries = append(entries, port53Entry{Proto: proto, Addr: localAddr, PID: pid})
		pids[pid] = ""
	}
	uniquePIDs := make([]int, 0, len(pids))
	for pid := range pids {
		uniquePIDs = append(uniquePIDs, pid)
		if len(uniquePIDs) >= 5 {
			break
		}
	}
	names := make([]string, len(uniquePIDs))
	var pwg sync.WaitGroup
	for i, pid := range uniquePIDs {
		pwg.Add(1)
		go func(idx, p int) {
			defer pwg.Done()
			names[idx] = lookupWindowsProcessName(p)
		}(i, pid)
	}
	pwg.Wait()
	for i, pid := range uniquePIDs {
		pids[pid] = names[i]
	}
	for i := range entries {
		entries[i].Proc = pids[entries[i].PID]
	}
	return entries
}

func lookupWindowsProcessName(pid int) string {
	out, err := runHiddenTimeout(1500*time.Millisecond, "tasklist", "/FO", "CSV", "/NH", "/FI", fmt.Sprintf("PID eq %d", pid))
	if err != nil {
		return ""
	}
	for _, line := range strings.Split(string(out), "\n") {
		line = strings.TrimSpace(line)
		if !strings.HasPrefix(line, `"`) {
			continue
		}
		if end := strings.Index(line[1:], `"`); end > 0 {
			return line[1 : 1+end]
		}
	}
	return ""
}

func collectWindowsNRPT(notes *[]string) []string {
	const nrptPath = `SYSTEM\CurrentControlSet\Services\Dnscache\Parameters\DnsPolicyConfig`
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, nrptPath, registry.READ)
	if err != nil {
		if notes != nil && err != registry.ErrNotExist {
			*notes = append(*notes, "NRPT 注册表读取失败: "+err.Error())
		}
		return nil
	}
	defer k.Close()

	names, err := k.ReadSubKeyNames(-1)
	if err != nil {
		if notes != nil {
			*notes = append(*notes, "NRPT 子键枚举失败: "+err.Error())
		}
		return nil
	}
	var out []string
	for _, sub := range names {
		sk, err := registry.OpenKey(k, sub, registry.READ)
		if err != nil {
			continue
		}
		nsList, _, _ := sk.GetStringsValue("Name")
		servers, _, _ := sk.GetStringValue("GenericDNSServers")
		comment, _, _ := sk.GetStringValue("Comment")
		_ = sk.Close()
		out = append(out, fmt.Sprintf("%s: ns=[%s] servers=%q comment=%q",
			sub, strings.Join(nsList, ","), strings.TrimSpace(servers), strings.TrimSpace(comment)))
	}
	return out
}

func collectWindowsSystemProxy(proxy *SystemProxyDiag) {
	const inetPath = `Software\Microsoft\Windows\CurrentVersion\Internet Settings`
	k, err := registry.OpenKey(registry.CURRENT_USER, inetPath, registry.READ)
	if err != nil {
		return
	}
	defer k.Close()

	enabled, _, _ := k.GetIntegerValue("ProxyEnable")
	server, _, _ := k.GetStringValue("ProxyServer")
	bypass, _, _ := k.GetStringValue("ProxyOverride")
	pac, _, _ := k.GetStringValue("AutoConfigURL")
	proxy.Server = strings.TrimSpace(server)
	proxy.Bypass = strings.TrimSpace(bypass)
	proxy.PAC = strings.TrimSpace(pac)
	proxy.Enabled = (enabled != 0 && proxy.Server != "") || proxy.PAC != ""
}
