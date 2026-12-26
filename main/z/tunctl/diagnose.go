package tunctl

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"time"

	"github.com/v2fly/v2ray-core/v5/app/tun/singtun"
)

// StaleLoopbackDNSInterfaces 返回 DNS 仅指向 127.0.0.1/::1 的物理网卡（异常退出残留）。
func StaleLoopbackDNSInterfaces() []string {
	return staleLoopbackDNSInterfaces()
}

// BindInterfaceKnown 判断名称是否在当前可绑定物理网卡列表中。
func BindInterfaceKnown(name string) bool {
	name = strings.TrimSpace(name)
	if name == "" {
		return false
	}
	for _, c := range ListBindInterfaceCandidates() {
		if c == name {
			return true
		}
	}
	return false
}

// InterfaceDiag 单个活跃网络接口的诊断信息。
type InterfaceDiag struct {
	Name      string
	Index     int
	MTU       int
	Up        bool
	IPv4s     []string
	IPv6s     []string
	DNS       []string
	IsTUN     bool
	IsVirtual bool
}

// SystemProxyDiag OS 系统代理与代理环境变量状态。
type SystemProxyDiag struct {
	Enabled    bool
	Server     string
	Bypass     string
	PAC        string
	EnvProxies []string
}

// TunDiagSnapshot 本机网卡、路由、DNS 接管与系统代理深度快照。
type TunDiagSnapshot struct {
	Interfaces          []InterfaceDiag
	TunInterfaceFound   bool
	TunInterfaceName    string
	TunInterfaceAddrs   []string
	SubnetConflicts     []string
	CompetingVPNs       []string
	HasGlobalIPv6       bool
	IPv6DefaultRoutes   []string
	IPv4KeyRoutes       []string
	FakeDNSRoutePresent bool
	SystemProxy         SystemProxyDiag
	OSDNSTakeover       []string
	Port53Listeners     []string
	Port53Conflict      string
	HelperStatus        string
	ProcessPriority     string
	ProcessPriorityLow  bool
	OSNotes             []string
}

// CollectTunDiagnostics 采集本机接口、网段冲突、竞争 VPN、关键路由、OS DNS 接管与系统代理状态。
func CollectTunDiagnostics(tunIPv4 string, tunPrefix int, tunIfName string) TunDiagSnapshot {
	ifaces := collectLiveInterfaces()
	snap := analyzeInterfacesDiag(ifaces, tunIPv4, tunPrefix, tunIfName)
	snap.SystemProxy.EnvProxies = collectProxyEnvVars()
	collectPlatformTunDiag(tunIPv4, &snap)
	return snap
}

func collectLiveInterfaces() []InterfaceDiag {
	rawIfaces, err := net.Interfaces()
	if err != nil {
		return nil
	}
	out := make([]InterfaceDiag, 0, len(rawIfaces))
	for _, iface := range rawIfaces {
		if iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		up := iface.Flags&net.FlagUp != 0
		addrs, err := iface.Addrs()
		if err != nil && !up {
			continue
		}
		var v4s, v6s []string
		for _, a := range addrs {
			ipnet, ok := a.(*net.IPNet)
			if !ok || ipnet.IP == nil || ipnet.IP.IsLoopback() {
				continue
			}
			ones, _ := ipnet.Mask.Size()
			if ip4 := ipnet.IP.To4(); ip4 != nil {
				v4s = append(v4s, fmt.Sprintf("%s/%d", ip4.String(), ones))
			} else {
				v6s = append(v6s, fmt.Sprintf("%s/%d", ipnet.IP.String(), ones))
			}
		}
		if !up && len(v4s) == 0 && len(v6s) == 0 {
			continue
		}
		out = append(out, InterfaceDiag{
			Name:      iface.Name,
			Index:     iface.Index,
			MTU:       iface.MTU,
			Up:        up,
			IPv4s:     v4s,
			IPv6s:     v6s,
			IsVirtual: isVirtualBindIfaceName(iface.Name),
		})
	}
	return out
}

func analyzeInterfacesDiag(ifaces []InterfaceDiag, tunIPv4 string, tunPrefix int, tunIfName string) TunDiagSnapshot {
	tunIPStr := strings.TrimSpace(tunIPv4)
	if tunIPStr == "" {
		tunIPStr = singtun.DefaultTunIPv4
	}
	if tunPrefix <= 0 || tunPrefix > 32 {
		tunPrefix = singtun.DefaultTunPrefix
	}
	var tunNet netip.Prefix
	if addr, err := netip.ParseAddr(tunIPStr); err == nil && addr.Is4() {
		tunNet = netip.PrefixFrom(addr, tunPrefix).Masked()
	}

	var snap TunDiagSnapshot
	snap.Interfaces = make([]InterfaceDiag, len(ifaces))
	copy(snap.Interfaces, ifaces)

	for i := range snap.Interfaces {
		ifc := &snap.Interfaces[i]
		isTUN := false
		if tunIfName != "" && strings.EqualFold(ifc.Name, strings.TrimSpace(tunIfName)) {
			isTUN = true
		}
		for _, cidr := range ifc.IPv4s {
			p, err := netip.ParsePrefix(cidr)
			if err != nil {
				continue
			}
			if p.Addr().String() == tunIPStr {
				isTUN = true
			}
		}
		ifc.IsTUN = isTUN
		if isTUN {
			snap.TunInterfaceFound = true
			snap.TunInterfaceName = ifc.Name
			snap.TunInterfaceAddrs = append(snap.TunInterfaceAddrs, ifc.IPv4s...)
			snap.TunInterfaceAddrs = append(snap.TunInterfaceAddrs, ifc.IPv6s...)
			continue
		}

		for _, cidr := range ifc.IPv4s {
			p, err := netip.ParsePrefix(cidr)
			if err != nil {
				continue
			}
			if tunNet.IsValid() && p.Masked().Overlaps(tunNet) {
				snap.SubnetConflicts = append(snap.SubnetConflicts, fmt.Sprintf("%s (%s 与 TUN %s 重叠)", ifc.Name, cidr, tunNet))
			}
		}
		for _, cidr := range ifc.IPv6s {
			p, err := netip.ParsePrefix(cidr)
			if err != nil {
				continue
			}
			addr := p.Addr()
			if ifc.Up && addr.IsGlobalUnicast() && !addr.IsPrivate() {
				snap.HasGlobalIPv6 = true
			}
		}
		if ifc.Up && isCompetingVPNName(ifc.Name) && (len(ifc.IPv4s) > 0 || len(ifc.IPv6s) > 0) {
			addrs := append(append([]string(nil), ifc.IPv4s...), ifc.IPv6s...)
			snap.CompetingVPNs = append(snap.CompetingVPNs, fmt.Sprintf("%s (%s)", ifc.Name, strings.Join(addrs, ", ")))
		}
	}
	return snap
}

func isCompetingVPNName(name string) bool {
	lower := strings.ToLower(strings.TrimSpace(name))
	if lower == "" {
		return false
	}
	for _, prefix := range []string{"tun", "utun", "tap", "wg", "ipsec", "tailscale", "zt", "ppp"} {
		if strings.HasPrefix(lower, prefix) {
			return true
		}
	}
	for _, sub := range []string{
		"wintun", "openvpn", "tap-windows", "wireguard", "tailscale", "zerotier",
		"clash", "mihomo", "sing-box", "sangfor", "anyconnect", "globalprotect",
		"forti", "pulse", "cisco", "surge", "loon", "nekobox", "v2ray",
	} {
		if strings.Contains(lower, sub) {
			return true
		}
	}
	return false
}

func collectProxyEnvVars() []string {
	keys := []string{"HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY"}
	var out []string
	seen := make(map[string]struct{})
	for _, base := range keys {
		for _, k := range []string{base, strings.ToLower(base)} {
			v := strings.TrimSpace(os.Getenv(k))
			if v == "" {
				continue
			}
			entry := k + "=" + redactProxyURL(v)
			if _, ok := seen[entry]; ok {
				continue
			}
			seen[entry] = struct{}{}
			out = append(out, entry)
		}
	}
	return out
}

func redactProxyURL(raw string) string {
	if u, err := url.Parse(raw); err == nil && u.User != nil {
		return u.Redacted()
	}
	return raw
}

func runDiagCmd(timeout time.Duration, name string, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	return exec.CommandContext(ctx, name, args...).CombinedOutput()
}

func isKeyIPv4RouteLine(line, tunIPv4 string) bool {
	trimmed := strings.TrimSpace(line)
	if trimmed == "" {
		return false
	}
	lower := strings.ToLower(trimmed)
	for _, tok := range []string{
		"0.0.0.0", "default", "0/1", "128.0/1", "128.0.0.0",
		"64.0.0.0", "192.0.0.0", "198.18.", "198.19.", "utun", "wintun", "tun0",
	} {
		if strings.Contains(lower, tok) {
			return true
		}
	}
	if tunIPv4 != "" && strings.Contains(lower, strings.ToLower(tunIPv4)) {
		return true
	}
	return false
}

func isFakeDNSRouteLine(line string) bool {
	lower := strings.ToLower(line)
	return strings.Contains(lower, "198.18.0.0") || strings.Contains(lower, "198.18.0/15") || strings.Contains(lower, "198.18/15")
}

var (
	fakeDNSFirstIP = netip.MustParseAddr("198.18.0.0")
	fakeDNSLastIP  = netip.MustParseAddr("198.19.255.255")
)

// darwinRouteCoversFakeDNS 判断 macOS `netstat -rn -f inet` 的单行路由是否已将 198.18.0.0/15 导向 TUN 网卡。
// macOS 使用 0/2、64/2、128.0/2、192.0.0/2 四段劫持，其中 192.0.0/2 -> utunX 已完整覆盖 FakeDNS 段，不需单独再写 198.18/15。
func darwinRouteCoversFakeDNS(line, tunIf string) bool {
	if isFakeDNSRouteLine(line) {
		return true
	}
	fields := strings.Fields(line)
	if len(fields) < 4 {
		return false
	}
	netif := fields[3]
	if tunIf != "" {
		if netif != tunIf {
			return false
		}
	} else if !strings.HasPrefix(strings.ToLower(netif), "utun") {
		return false
	}
	p, ok := parseBSDShortIPv4Prefix(fields[0])
	if !ok {
		return false
	}
	return p.Contains(fakeDNSFirstIP) && p.Contains(fakeDNSLastIP)
}

// parseBSDShortIPv4Prefix 解析 macOS netstat 缩写网段（如 "192.0.0/2"、"128.0/1"、"198.18/15"、"0/2"）。
func parseBSDShortIPv4Prefix(token string) (netip.Prefix, bool) {
	if p, err := netip.ParsePrefix(token); err == nil && p.Addr().Is4() {
		return p.Masked(), true
	}
	slash := strings.IndexByte(token, '/')
	if slash <= 0 {
		return netip.Prefix{}, false
	}
	head, bits := token[:slash], token[slash+1:]
	parts := strings.Split(head, ".")
	if len(parts) < 1 || len(parts) > 4 {
		return netip.Prefix{}, false
	}
	for len(parts) < 4 {
		parts = append(parts, "0")
	}
	p, err := netip.ParsePrefix(strings.Join(parts, ".") + "/" + bits)
	if err != nil || !p.Addr().Is4() {
		return netip.Prefix{}, false
	}
	return p.Masked(), true
}

func isKeyIPv6RouteLine(line string) bool {
	lower := strings.ToLower(strings.TrimSpace(line))
	if lower == "" {
		return false
	}
	for _, tok := range []string{"default", "::/0", "::/1", "8000::/1", "2000::/3"} {
		if strings.Contains(lower, tok) {
			return true
		}
	}
	return false
}

type port53Entry struct {
	Proto string
	Addr  string
	PID   int
	Proc  string
}

func formatPort53Entries(entries []port53Entry) []string {
	out := make([]string, 0, len(entries))
	for _, e := range entries {
		proc := strings.TrimSpace(e.Proc)
		if proc == "" {
			proc = "?"
		}
		out = append(out, fmt.Sprintf("%s %s pid=%d proc=%s", e.Proto, e.Addr, e.PID, proc))
	}
	return out
}

func classifyPort53Addr(addr string) (wildcard bool, loopback bool, isIPv6 bool, ok bool) {
	addr = strings.TrimSpace(addr)
	if !strings.HasSuffix(addr, ":53") {
		return false, false, false, false
	}
	host := strings.TrimSuffix(addr, ":53")
	host = strings.TrimPrefix(host, "[")
	host = strings.TrimSuffix(host, "]")
	switch host {
	case "127.0.0.1":
		return false, true, false, true
	case "::1":
		return false, true, true, true
	case "0.0.0.0", "*":
		return true, false, false, true
	case "::":
		return true, false, true, true
	default:
		return false, false, false, false
	}
}

func isPort53BindAddr(addr string) bool {
	_, _, _, ok := classifyPort53Addr(addr)
	return ok
}

func findPort53Conflict(entries []port53Entry, selfPID int) string {
	type protoFamily struct {
		proto  string
		isIPv6 bool
	}
	ownLoopback := make(map[protoFamily]bool)
	for _, e := range entries {
		_, loopback, isIPv6, ok := classifyPort53Addr(e.Addr)
		if !ok || !loopback {
			continue
		}
		procLower := strings.ToLower(strings.TrimSpace(e.Proc))
		if (selfPID > 0 && e.PID == selfPID) || strings.Contains(procLower, "v2ray-helper") {
			ownLoopback[protoFamily{proto: strings.ToUpper(e.Proto), isIPv6: isIPv6}] = true
		}
	}

	for _, e := range entries {
		wildcard, _, isIPv6, ok := classifyPort53Addr(e.Addr)
		if !ok {
			continue
		}
		if selfPID > 0 && e.PID == selfPID {
			continue
		}
		procLower := strings.ToLower(strings.TrimSpace(e.Proc))
		if strings.Contains(procLower, "v2ray-helper") {
			continue
		}
		// 精确回环地址 (127.0.0.1:53 / [::1]:53) 匹配优先级高于通配 (0.0.0.0:53 / [::]:53)；
		// 本进程已成功持有同协议同地址族的精确回环监听时，外部通配监听（如 Windows ICS）不会抢走本机 DNS。
		if wildcard && ownLoopback[protoFamily{proto: strings.ToUpper(e.Proto), isIPv6: isIPv6}] {
			continue
		}
		proc := strings.TrimSpace(e.Proc)
		if proc == "" {
			proc = "unknown"
		}
		return fmt.Sprintf("%s %s 被 pid=%d (%s) 占用", e.Proto, e.Addr, e.PID, proc)
	}
	return ""
}

func parsePort53Int(s string) int {
	n, err := strconv.Atoi(strings.TrimSpace(s))
	if err != nil {
		return 0
	}
	return n
}
