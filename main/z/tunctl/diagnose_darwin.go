//go:build darwin

package tunctl

import (
	"fmt"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/v2fly/v2ray-core/v5/app/tun/singtun"
)

func staleLoopbackDNSInterfaces() []string {
	out, err := runDiagCmd(1500*time.Millisecond, "/usr/sbin/networksetup", "-listallnetworkservices")
	if err != nil {
		return nil
	}
	var stale []string
	for _, line := range strings.Split(string(out), "\n") {
		svc := strings.TrimSpace(line)
		if svc == "" || strings.HasPrefix(svc, "An asterisk") || strings.HasPrefix(svc, "*") {
			continue
		}
		dnsOut, derr := runDiagCmd(1200*time.Millisecond, "/usr/sbin/networksetup", "-getdnsservers", svc)
		if derr != nil {
			continue
		}
		lines := strings.Split(strings.TrimSpace(string(dnsOut)), "\n")
		var servers []string
		for _, l := range lines {
			l = strings.TrimSpace(l)
			if l != "" && !strings.Contains(strings.ToLower(l), "there aren't any dns servers") {
				servers = append(servers, l)
			}
		}
		if len(servers) == 0 {
			continue
		}
		onlyTun := true
		for _, s := range servers {
			if s != "127.0.0.1" && s != "::1" && s != singtun.DefaultTunIPv4 {
				isLegacy := false
				for _, leg := range singtun.LegacyTunIPv4s {
					if s == leg {
						isLegacy = true
						break
					}
				}
				if !isLegacy {
					onlyTun = false
					break
				}
			}
		}
		if onlyTun {
			stale = append(stale, svc)
		}
	}
	return stale
}

func collectPlatformTunDiag(tunIPv4 string, snap *TunDiagSnapshot) {
	var (
		wg           sync.WaitGroup
		helperStatus string
		dnsTakeover  []string
		dnsNote      string
		sysProxy     SystemProxyDiag
		routes4      []string
		routes6      []string
		fakePresent  bool
		port53       []port53Entry
	)

	wg.Add(6)
	go func() {
		defer wg.Done()
		c := NewHelperClient()
		if err := c.Ping(); err != nil {
			helperStatus = "未就绪: " + err.Error()
		} else if up, ifn, serr := c.Status(); serr == nil {
			helperStatus = fmt.Sprintf("在线 (up=%v ifname=%q)", up, ifn)
		} else {
			helperStatus = "在线 (status error: " + serr.Error() + ")"
		}
	}()
	go func() {
		defer wg.Done()
		if out, err := runDiagCmd(2*time.Second, "/usr/sbin/scutil", "--dns"); err == nil {
			dnsTakeover = parseDarwinScutilDNS(string(out))
		} else {
			dnsNote = "scutil --dns: " + err.Error()
		}
	}()
	go func() {
		defer wg.Done()
		if out, err := runDiagCmd(2*time.Second, "/usr/sbin/scutil", "--proxy"); err == nil {
			parseDarwinScutilProxy(string(out), &sysProxy)
		}
	}()
	tunIf := snap.TunInterfaceName
	go func() {
		defer wg.Done()
		if out4, err := runDiagCmd(2*time.Second, "/usr/sbin/netstat", "-rn", "-f", "inet"); err == nil {
			for _, line := range strings.Split(string(out4), "\n") {
				trimmed := strings.TrimSpace(line)
				if darwinRouteCoversFakeDNS(trimmed, tunIf) {
					fakePresent = true
				}
				if isKeyIPv4RouteLine(trimmed, tunIPv4) && len(routes4) < 24 {
					routes4 = append(routes4, strings.Join(strings.Fields(trimmed), " "))
				}
			}
		}
	}()
	go func() {
		defer wg.Done()
		if out6, err := runDiagCmd(2*time.Second, "/usr/sbin/netstat", "-rn", "-f", "inet6"); err == nil {
			for _, line := range strings.Split(string(out6), "\n") {
				trimmed := strings.TrimSpace(line)
				if isKeyIPv6RouteLine(trimmed) && len(routes6) < 12 {
					routes6 = append(routes6, strings.Join(strings.Fields(trimmed), " "))
				}
			}
		}
	}()
	go func() {
		defer wg.Done()
		port53 = collectDarwinPort53()
	}()
	wg.Wait()

	snap.HelperStatus = helperStatus
	snap.OSDNSTakeover = dnsTakeover
	if dnsNote != "" {
		snap.OSNotes = append(snap.OSNotes, dnsNote)
	}
	if sysProxy.Enabled || sysProxy.Server != "" || sysProxy.PAC != "" {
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

func collectDarwinPort53() []port53Entry {
	out, err := runDiagCmd(2*time.Second, "/usr/sbin/lsof", "-nP", "-i", ":53")
	if err != nil {
		return nil
	}
	var entries []port53Entry
	seen := make(map[string]struct{})
	for _, line := range strings.Split(string(out), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 9 || fields[0] == "COMMAND" {
			continue
		}
		proc := fields[0]
		pid := parsePort53Int(fields[1])
		proto := ""
		addr := ""
		for i, f := range fields {
			if (f == "TCP" || f == "UDP") && i+1 < len(fields) {
				proto = f
				addr = fields[i+1]
				break
			}
		}
		if proto == "" || strings.Contains(addr, "->") {
			continue
		}
		if proto == "TCP" && !strings.Contains(line, "(LISTEN)") {
			continue
		}
		if !isPort53BindAddr(addr) {
			continue
		}
		key := fmt.Sprintf("%s|%s|%d", proto, addr, pid)
		if _, ok := seen[key]; ok {
			continue
		}
		seen[key] = struct{}{}
		entries = append(entries, port53Entry{Proto: proto, Addr: addr, PID: pid, Proc: proc})
	}
	return entries
}

func parseDarwinScutilDNS(raw string) []string {
	var out []string
	var cur []string
	flush := func() {
		if len(cur) > 0 {
			out = append(out, strings.Join(cur, " "))
			cur = nil
		}
	}
	for _, line := range strings.Split(raw, "\n") {
		t := strings.TrimSpace(line)
		if strings.HasPrefix(t, "resolver #") {
			flush()
			cur = append(cur, t)
			continue
		}
		if strings.HasPrefix(t, "domain") || strings.HasPrefix(t, "nameserver[") || strings.HasPrefix(t, "if_index") {
			cur = append(cur, strings.Join(strings.Fields(t), " "))
		}
		if len(out) >= 12 {
			break
		}
	}
	flush()
	return out
}

func parseDarwinScutilProxy(raw string, proxy *SystemProxyDiag) {
	kv := make(map[string]string)
	for _, line := range strings.Split(raw, "\n") {
		parts := strings.SplitN(line, ":", 2)
		if len(parts) != 2 {
			continue
		}
		kv[strings.TrimSpace(parts[0])] = strings.TrimSpace(parts[1])
	}
	var servers []string
	if kv["HTTPEnable"] == "1" && kv["HTTPProxy"] != "" {
		servers = append(servers, fmt.Sprintf("http=%s:%s", kv["HTTPProxy"], kv["HTTPPort"]))
	}
	if kv["HTTPSEnable"] == "1" && kv["HTTPSProxy"] != "" {
		servers = append(servers, fmt.Sprintf("https=%s:%s", kv["HTTPSProxy"], kv["HTTPSPort"]))
	}
	if kv["SOCKSEnable"] == "1" && kv["SOCKSProxy"] != "" {
		servers = append(servers, fmt.Sprintf("socks=%s:%s", kv["SOCKSProxy"], kv["SOCKSPort"]))
	}
	if kv["ProxyAutoConfigEnable"] == "1" && kv["ProxyAutoConfigURLString"] != "" {
		proxy.PAC = kv["ProxyAutoConfigURLString"]
	}
	proxy.Server = strings.Join(servers, ", ")
	proxy.Enabled = len(servers) > 0 || proxy.PAC != ""
}
