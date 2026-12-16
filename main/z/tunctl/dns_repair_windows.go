//go:build windows

package tunctl

import (
	"fmt"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/v2fly/v2ray-core/v5/main/z/winutil"
	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

var (
	dnsapiDLL              = windows.NewLazySystemDLL("dnsapi.dll")
	procFlushResolverCache = dnsapiDLL.NewProc("DnsFlushResolverCache")
)

func flushWindowsDNSCache() {
	if err := procFlushResolverCache.Find(); err == nil {
		if r1, _, _ := procFlushResolverCache.Call(); r1 != 0 {
			return
		}
	}
	_, _ = runHidden("ipconfig", "/flushdns")
}

const createNoWindow = 0x08000000

func runHidden(name string, args ...string) ([]byte, error) {
	if !filepath.IsAbs(name) && !strings.ContainsAny(name, `/\`) {
		name = winutil.System32(name)
	}
	cmd := exec.Command(name, args...)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: createNoWindow}
	return cmd.CombinedOutput()
}

// RepairStaleSystemDNS 仅清理历史版本把物理网卡 DNS 钉成 127.0.0.1 的残留；新主路径不再改物理网卡。
func RepairStaleSystemDNS() error {
	clearWindowsNrpt()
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
			_ = restoreInterfaceDNSDHCP(iface)
		}
	}
	flushWindowsDNSCache()
	return nil
}

func restoreInterfaceDNSDHCP(iface string) error {
	iface = strings.TrimSpace(iface)
	if iface == "" {
		return nil
	}
	out, err := runHidden("netsh", "interface", "ip", "set", "dns", "name="+iface, "dhcp")
	if err != nil {
		return fmt.Errorf("restore dns dhcp %s: %w (%s)", iface, err, strings.TrimSpace(string(out)))
	}
	flushWindowsDNSCache()
	return nil
}

func interfaceDNSServers(iface string) ([]string, error) {
	out, err := runHidden("netsh", "interface", "ip", "show", "dns", "name="+iface)
	if err != nil {
		return nil, err
	}
	var servers []string
	for _, line := range strings.Split(string(out), "\n") {
		line = strings.TrimSpace(line)
		if i := strings.LastIndex(line, ":"); i >= 0 {
			cand := strings.TrimSpace(line[i+1:])
			if looksIPv4(cand) {
				servers = append(servers, cand)
			}
		}
		fields := strings.Fields(line)
		if len(fields) == 1 && looksIPv4(fields[0]) {
			servers = append(servers, fields[0])
		}
	}
	return uniqueStrings(servers), nil
}

func looksIPv4(s string) bool {
	parts := strings.Split(s, ".")
	if len(parts) != 4 {
		return false
	}
	for _, p := range parts {
		if p == "" {
			return false
		}
		for _, c := range p {
			if c < '0' || c > '9' {
				return false
			}
		}
	}
	return true
}

func uniqueStrings(in []string) []string {
	seen := map[string]struct{}{}
	var out []string
	for _, s := range in {
		if _, ok := seen[s]; ok {
			continue
		}
		seen[s] = struct{}{}
		out = append(out, s)
	}
	return out
}

const (
	nrptPolicyConfigPath = `SYSTEM\CurrentControlSet\Services\Dnscache\Parameters\DnsPolicyConfig`
	nrptRocketRuleSubkey = "{7B9D2A41-6C5E-4F8B-9D31-524F434B4554}"
	nrptRocketComment    = "rocket-tun"
)

func removeWindowsNrptKeys() bool {
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, nrptPolicyConfigPath, registry.ENUMERATE_SUB_KEYS|registry.QUERY_VALUE)
	if err != nil {
		return false
	}
	defer k.Close()

	names, err := k.ReadSubKeyNames(-1)
	if err != nil {
		return false
	}
	removed := false
	for _, sub := range names {
		sk, err := registry.OpenKey(k, sub, registry.QUERY_VALUE)
		if err != nil {
			continue
		}
		comment, _, _ := sk.GetStringValue("Comment")
		_ = sk.Close()
		if strings.TrimSpace(comment) == nrptRocketComment || strings.EqualFold(sub, nrptRocketRuleSubkey) {
			if registry.DeleteKey(k, sub) == nil {
				removed = true
			}
		}
	}
	return removed
}

// ensureWindowsNrpt 直接写注册表 NRPT 规则，让系统解析收口到 TUN 127.0.0.1（不依赖 powershell.exe）。
func ensureWindowsNrpt() error {
	removeWindowsNrptKeys()
	k, _, err := registry.CreateKey(
		registry.LOCAL_MACHINE,
		nrptPolicyConfigPath+`\`+nrptRocketRuleSubkey,
		registry.SET_VALUE|registry.QUERY_VALUE,
	)
	if err != nil {
		return fmt.Errorf("nrpt registry create: %w", err)
	}
	defer k.Close()

	for _, writeErr := range []error{
		k.SetStringValue("Comment", nrptRocketComment),
		k.SetStringValue("DisplayName", ""),
		k.SetStringValue("IPSECCARestriction", ""),
		k.SetStringsValue("Name", []string{"."}),
		k.SetStringValue("GenericDNSServers", "127.0.0.1"),
		k.SetDWordValue("ConfigOptions", 0x8),
		k.SetDWordValue("Version", 0x2),
	} {
		if writeErr != nil {
			return fmt.Errorf("nrpt registry write: %w", writeErr)
		}
	}
	flushWindowsDNSCache()
	return nil
}

func clearWindowsNrpt() {
	if removeWindowsNrptKeys() {
		flushWindowsDNSCache()
	}
}
