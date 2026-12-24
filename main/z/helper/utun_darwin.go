//go:build darwin

package helper

import (
	"errors"
	"fmt"
	"log"
	"net"
	"net/netip"
	"os/exec"
	"strings"
	"unsafe"

	"golang.org/x/sys/unix"

	"github.com/v2fly/v2ray-core/v5/app/tun/singtun"
)

const (
	utunControlName = "com.apple.net.utun_control"
	sysprotoControl = 2
)

type sockaddrCtl struct {
	sc_len      uint8
	sc_family   uint8
	ss_sysaddr  uint16
	sc_id       uint32
	sc_unit     uint32
	sc_reserved [5]uint32
}

func openUTun(name string) (int, string, error) {
	fd, err := unix.Socket(unix.AF_SYSTEM, unix.SOCK_DGRAM, sysprotoControl)
	if err != nil {
		return 0, "", fmt.Errorf("socket: %w", err)
	}

	var ctlInfo struct {
		ctl_id   uint32
		ctl_name [96]byte
	}
	copy(ctlInfo.ctl_name[:], utunControlName)
	if _, _, errno := unix.Syscall(unix.SYS_IOCTL, uintptr(fd), uintptr(0xc0644e03), uintptr(unsafe.Pointer(&ctlInfo))); errno != 0 {
		_ = unix.Close(fd)
		return 0, "", fmt.Errorf("ctl info: %w", errno)
	}

	unit := uint32(0)
	if name != "" {
		var n int
		if _, err := fmt.Sscanf(name, "utun%d", &n); err == nil && n > 0 {
			unit = uint32(n)
		}
	}

	addr := sockaddrCtl{
		sc_len:     uint8(unsafe.Sizeof(sockaddrCtl{})),
		sc_family:  unix.AF_SYSTEM,
		ss_sysaddr: sysprotoControl,
		sc_id:      ctlInfo.ctl_id,
		sc_unit:    unit,
	}
	if _, _, errno := unix.Syscall(unix.SYS_CONNECT, uintptr(fd), uintptr(unsafe.Pointer(&addr)), uintptr(addr.sc_len)); errno != 0 {
		_ = unix.Close(fd)
		return 0, "", fmt.Errorf("connect: %w", errno)
	}
	if err := unix.SetNonblock(fd, true); err != nil {
		_ = unix.Close(fd)
		return 0, "", fmt.Errorf("nonblock: %w", err)
	}
	ifName, err := utunName(fd)
	if err != nil {
		_ = unix.Close(fd)
		return 0, "", fmt.Errorf("ifname: %w", err)
	}
	return fd, ifName, nil
}

func utunName(fd int) (string, error) {
	if name, err := unix.GetsockoptString(fd, sysprotoControl, 2); err == nil && name != "" {
		return name, nil
	}
	var name [unix.IFNAMSIZ]byte
	_, _, errno := unix.Syscall(unix.SYS_IOCTL, uintptr(fd), uintptr(0x40207462), uintptr(unsafe.Pointer(&name[0])))
	if errno != 0 {
		return "", errno
	}
	n := 0
	for n < len(name) && name[n] != 0 {
		n++
	}
	return string(name[:n]), nil
}

func setDarwinMTU(ifName string, mtu int) error {
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM, 0)
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	var ifr struct {
		name [unix.IFNAMSIZ]byte
		mtu  int32
		pad  [20]byte
	}
	copy(ifr.name[:], ifName)
	ifr.mtu = int32(mtu)
	_, _, errno := unix.Syscall(unix.SYS_IOCTL, uintptr(fd), uintptr(unix.SIOCSIFMTU), uintptr(unsafe.Pointer(&ifr)))
	if errno != 0 {
		return errno
	}
	return nil
}

func assignDarwinInterfaceIP(ifName, ip string, prefix int) error {
	if ip == "" {
		ip = singtun.DefaultTunIPv4
	}
	if prefix <= 0 {
		prefix = singtun.DefaultTunPrefix
	}
	addr, err := netip.ParseAddr(ip)
	if err != nil || !addr.Is4() {
		return fmt.Errorf("invalid tun ipv4: %s", ip)
	}
	pfx := netip.PrefixFrom(addr, prefix)
	if !pfx.IsValid() {
		return fmt.Errorf("invalid tun prefix: %s/%d", ip, prefix)
	}
	peer := addr.Next()
	if !pfx.Contains(peer) {
		peer = addr.Prev()
	}
	if !pfx.Contains(peer) {
		return fmt.Errorf("tun prefix %s/%d too small for sing-tun", ip, prefix)
	}
	cmd := exec.Command("/sbin/ifconfig", ifName, "inet", addr.String(), peer.String(), "up")
	if out, runErr := cmd.CombinedOutput(); runErr != nil {
		return fmt.Errorf("ifconfig: %w (%s)", runErr, strings.TrimSpace(string(out)))
	}
	return nil
}

func darwinDefaultGateway() (string, error) {
	gw, _, err := darwinDefaultEndpoint()
	return gw, err
}

func isDarwinVirtualIface(name string) bool {
	lower := strings.ToLower(strings.TrimSpace(name))
	if lower == "" {
		return true
	}
	for _, prefix := range []string{
		"tun", "utun", "tap", "wg", "ipsec", "tailscale", "zt", "feth",
		"awdl", "llw", "bridge", "gif", "stf", "ap", "anpi",
	} {
		if strings.HasPrefix(lower, prefix) {
			return true
		}
	}
	return false
}

// darwinDefaultEndpoint 默认物理网关，以及该网卡当前的 IPv4。DHCP 换地址时网关字符串可以不变。
func darwinDefaultEndpoint() (gateway, src string, err error) {
	gw, iface, err := DarwinDefaultPhysicalRoute(isDarwinVirtualIface)
	if err != nil {
		return "", "", err
	}
	return gw, interfaceIPv4(iface), nil
}

func interfaceIPv4(name string) string {
	ifc, err := net.InterfaceByName(name)
	if err != nil {
		return ""
	}
	addrs, err := ifc.Addrs()
	if err != nil {
		return ""
	}
	for _, a := range addrs {
		n, ok := a.(*net.IPNet)
		if !ok || n.IP == nil {
			continue
		}
		ip4 := n.IP.To4()
		if ip4 == nil || ip4.IsLinkLocalUnicast() {
			continue
		}
		return ip4.String()
	}
	return ""
}

func applyDarwinBypassHosts(hosts []string) error {
	if len(hosts) == 0 {
		return nil
	}
	gateway, src, err := darwinDefaultEndpoint()
	if err != nil {
		return err
	}
	routes, _ := fetchDarwinRoutes()
	for _, host := range hosts {
		host = strings.TrimSpace(host)
		if !isRouteIPv4(host) || darwinRouteCurrent(routes, host, gateway, src) {
			continue
		}
		// 必须用默认网关，不能用 -interface en0；否则 macOS 会给公网 IP 写 permanent ARP 到本机 MAC。
		// 用 upsert（先 add，遇 File exists 再 delete+add 重建），避免旧网关或旧源 IP 残留。
		if err := upsertDarwinRoute(
			darwinBypassHostDeleteArgs(host),
			routeArgsWithSrc(darwinBypassHostRouteArgs(host, gateway), src),
		); err != nil {
			return fmt.Errorf("bypass route %s: %w", host, err)
		}
	}
	return nil
}

func applyDarwinBypassNetworks(cidrs []string) error {
	if len(cidrs) == 0 {
		return nil
	}
	gateway, err := darwinDefaultGateway()
	if err != nil {
		return err
	}
	for _, cidr := range cidrs {
		ip, prefix, ok := strings.Cut(cidr, "/")
		if !ok {
			continue
		}
		mask := cidrMask(prefix)
		if mask == "" {
			continue
		}
		if out, err := runDarwinRoute(darwinBypassNetworkRouteArgs(ip, mask, gateway)...); err != nil {
			if routeExists(out) {
				continue
			}
			return fmt.Errorf("bypass net %s: %w", cidr, err)
		}
	}
	return nil
}

func removeDarwinBypassHosts(hosts []string) {
	removeDarwinBypassHostsWithGateway(hosts, "")
}

func removeDarwinBypassHostsWithGateway(hosts []string, gateway string) {
	gateway = strings.TrimSpace(gateway)
	for _, host := range hosts {
		host = strings.TrimSpace(host)
		if host == "" {
			continue
		}
		args := []string{"-n", "delete", "-host", host}
		if isRouteIPv4(gateway) {
			args = append(args, gateway)
		}
		cmd := exec.Command("/sbin/route", args...)
		_ = cmd.Run()
		clearDarwinHostARP(host)
	}
}

func isRouteIPv4(host string) bool {
	ip := net.ParseIP(host)
	return ip != nil && ip.To4() != nil
}

func darwinBypassHostRouteArgs(host, gateway string) []string {
	return []string{"-n", "add", "-host", host, gateway}
}

func darwinBypassHostDeleteArgs(host string) []string {
	return []string{"-n", "delete", "-host", host}
}

func darwinBypassNetworkRouteArgs(ip, mask, gateway string) []string {
	return []string{"-n", "add", "-net", ip, "-netmask", mask, gateway}
}

func darwinBypassNetworkDeleteArgs(ip, mask string) []string {
	return []string{"-n", "delete", "-net", ip, "-netmask", mask}
}

func routeNotInTable(out string) bool {
	return strings.Contains(out, "not in table")
}

// upsertDarwinRoute 先添加；条目已存在（File exists）时先精确删除旧条目再重新添加。
// 不能先 change（macOS 对不存在的 -host 做 change 会改写 utun 的 /2 路由），
// 也不能在 File exists 后用 change：macOS XNU 的 RTM_CHANGE 在同网卡换 IP 后会残留旧 rt_ifa，
// 导致 wire/DNS 拨号持续报 connect: can't assign requested address。
func upsertDarwinRoute(deleteArgs, addArgs []string) error {
	return upsertDarwinRouteWithRunner(deleteArgs, addArgs, func(args []string) ([]byte, error) {
		return exec.Command("/sbin/route", args...).CombinedOutput()
	})
}

func upsertDarwinRouteWithRunner(deleteArgs, addArgs []string, run func([]string) ([]byte, error)) error {
	out, err := run(addArgs)
	if err = darwinRouteErr(out, err); err == nil {
		return nil
	}
	if !routeExists(string(out)) {
		return fmt.Errorf("%s: %w", addArgs[0], err)
	}
	delOut, delErr := run(deleteArgs)
	if delErr = darwinRouteErr(delOut, delErr); delErr != nil && !routeNotInTable(string(delOut)) {
		return fmt.Errorf("delete before re-add: %w", delErr)
	}
	out, err = run(addArgs)
	if err = darwinRouteErr(out, err); err == nil || routeExists(string(out)) {
		return nil
	}
	return fmt.Errorf("%s: %w", addArgs[0], err)
}

// runDarwinRoute 执行 /sbin/route，返回去掉首尾空白的输出。
func runDarwinRoute(args ...string) (string, error) {
	out, err := exec.Command("/sbin/route", args...).CombinedOutput()
	return strings.TrimSpace(string(out)), darwinRouteErr(out, err)
}

// darwinRouteErr 判定 /sbin/route 是否失败：macOS 写路由失败（File exists、not in table 等）时退出码仍为 0，
// 只会在输出里打印 "writing to routing socket"，不能只看退出码。
func darwinRouteErr(out []byte, err error) error {
	text := strings.TrimSpace(string(out))
	if err != nil {
		return fmt.Errorf("%w (%s)", err, text)
	}
	if strings.Contains(text, "routing socket") {
		return errors.New(text)
	}
	return nil
}

func routeExists(out string) bool {
	return strings.Contains(out, "File exists")
}

func routeArgsWithSrc(args []string, src string) []string {
	if src == "" || len(args) < 2 {
		return args
	}
	out := make([]string, 0, len(args)+2)
	out = append(out, args[:2]...)
	out = append(out, "-ifa", src)
	out = append(out, args[2:]...)
	return out
}

func retargetDarwinBypass(hosts, cidrs []string, gateway, src string) error {
	routes, _ := fetchDarwinRoutes()
	for _, host := range hosts {
		host = strings.TrimSpace(host)
		if !isRouteIPv4(host) || darwinRouteCurrent(routes, host, gateway, src) {
			continue
		}
		if err := upsertDarwinRoute(
			darwinBypassHostDeleteArgs(host),
			routeArgsWithSrc(darwinBypassHostRouteArgs(host, gateway), src),
		); err != nil {
			return fmt.Errorf("bypass route %s: %w", host, err)
		}
	}
	for _, cidr := range cidrs {
		ip, prefix, ok := strings.Cut(cidr, "/")
		if !ok {
			continue
		}
		mask := cidrMask(prefix)
		if mask == "" || darwinRouteCurrent(routes, cidr, gateway, src) {
			continue
		}
		if err := upsertDarwinRoute(
			darwinBypassNetworkDeleteArgs(ip, mask),
			routeArgsWithSrc(darwinBypassNetworkRouteArgs(ip, mask, gateway), src),
		); err != nil {
			return fmt.Errorf("bypass net %s: %w", cidr, err)
		}
	}
	return nil
}

// ensureDarwinBypassPresent 补装被外部 VPN 断开时删除的绕行条目；表里已有的条目跳过，不抢占活跃 VPN 路由。
func ensureDarwinBypassPresent(hosts, cidrs []string, gateway, src string) (int, error) {
	routes, err := fetchDarwinRoutes()
	if err != nil {
		return 0, err
	}
	present := func(dst string) bool {
		p, ok := parseRoutePrefix(dst)
		if !ok {
			return true
		}
		_, ok = darwinRouteFor(routes, p)
		return ok
	}
	added := 0
	for _, host := range hosts {
		host = strings.TrimSpace(host)
		if !isRouteIPv4(host) || present(host) {
			continue
		}
		out, err := runDarwinRoute(routeArgsWithSrc(darwinBypassHostRouteArgs(host, gateway), src)...)
		if err != nil {
			if routeExists(out) {
				continue
			}
			return added, fmt.Errorf("bypass route %s: %w", host, err)
		}
		added++
	}
	for _, cidr := range cidrs {
		ip, prefix, ok := strings.Cut(cidr, "/")
		if !ok {
			continue
		}
		mask := cidrMask(prefix)
		if mask == "" || present(cidr) {
			continue
		}
		out, err := runDarwinRoute(routeArgsWithSrc(darwinBypassNetworkRouteArgs(ip, mask, gateway), src)...)
		if err != nil {
			if routeExists(out) {
				continue
			}
			return added, fmt.Errorf("bypass net %s: %w", cidr, err)
		}
		added++
	}
	return added, nil
}

func (s *Server) refreshBypassGateway() error {
	gateway, src, err := darwinDefaultEndpoint()
	if err != nil {
		return err
	}
	s.pruneDeadBypassHosts()
	s.mu.Lock()
	same := gateway == s.bypassGateway && (src == "" || src == s.bypassSrc)
	hosts := append([]string(nil), s.bypassHosts...)
	networks := append([]string(nil), s.bypassNetworks...)
	var oldDynamic []string
	oldGw := s.bypassGateway
	if !same && len(s.dynamicBypassHosts) > 0 {
		oldDynamic = mapKeys(s.dynamicBypassHosts)
		s.dynamicBypassHosts = nil
	}
	s.mu.Unlock()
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
		go s.cleanupStaleDynamicBypassHosts(oldDynamic, oldGw)
	}
	s.mu.Lock()
	s.bypassGateway = gateway
	s.bypassSrc = src
	s.mu.Unlock()
	log.Printf("绕行 %s src %s", gateway, src)
	return nil
}

// pruneDeadBypassHosts 删除源地址已失效的绕行；静态绕行随后由补装/改网关按当前网络重建，
// 动态绕行移出内存表，下次直连时按当前网络重新添加。
func (s *Server) pruneDeadBypassHosts() {
	dead := pruneDeadDarwinBypassHosts()
	if len(dead) == 0 {
		return
	}
	s.mu.Lock()
	for _, host := range dead {
		delete(s.dynamicBypassHosts, host)
	}
	s.mu.Unlock()
	log.Printf("清理源地址已失效的绕行路由 %d 条", len(dead))
}

// cleanupStaleDynamicBypassHosts 清理切换网关前遗留的动态绕行路由；
// 跳过已被新网关重新加入 s.bypassHostSet / s.dynamicBypassHosts 的主机，避免误删新路由。
func (s *Server) cleanupStaleDynamicBypassHosts(hosts []string, oldGateway string) {
	oldGateway = strings.TrimSpace(oldGateway)
	for _, host := range hosts {
		host = strings.TrimSpace(host)
		if host == "" {
			continue
		}
		s.mu.Lock()
		_, inStatic := s.bypassHostSet[host]
		_, inDynamic := s.dynamicBypassHosts[host]
		s.mu.Unlock()
		if inStatic || inDynamic {
			continue
		}
		removeDarwinBypassHostsWithGateway([]string{host}, oldGateway)
	}
}

func clearDarwinHostARP(host string) {
	cmd := exec.Command("/usr/sbin/arp", "-d", host)
	_ = cmd.Run()
}

func removeDarwinBypassNetworks(cidrs []string) {
	removeDarwinBypassNetworksWithGateway(cidrs, "")
}

func removeDarwinBypassNetworksWithGateway(cidrs []string, gateway string) {
	gateway = strings.TrimSpace(gateway)
	for _, cidr := range cidrs {
		ip, prefix, ok := strings.Cut(cidr, "/")
		if !ok {
			continue
		}
		mask := cidrMask(prefix)
		if mask == "" {
			continue
		}
		args := []string{"-n", "delete", "-net", ip, "-netmask", mask}
		if isRouteIPv4(gateway) {
			args = append(args, gateway)
		}
		cmd := exec.Command("/sbin/route", args...)
		_ = cmd.Run()
	}
}

func applyDarwinRoutes(ifName string, routes []string) error {
	_, err := applyDarwinRoutesCount(ifName, routes)
	return err
}

// applyDarwinRoutesCount 补装缺失的 TUN 捕获路由，修复被改写到物理网卡的条目；返回实际写入条数。
// 被外部 VPN 隧道口占用的条目保持不动。
func applyDarwinRoutesCount(ifName string, routes []string) (int, error) {
	table, err := fetchDarwinRoutes()
	if err != nil {
		return 0, err
	}
	added := 0
	for _, cidr := range routes {
		ip, prefix, ok := strings.Cut(cidr, "/")
		if !ok {
			continue
		}
		mask := cidrMask(prefix)
		dst, pok := parseRoutePrefix(cidr)
		if mask == "" || !pok {
			continue
		}
		switch planDarwinTUNRoute(table, dst, ifName) {
		case tunRouteKeep, tunRouteForeign:
			continue
		case tunRouteRepair:
			old, _ := darwinRouteFor(table, dst)
			log.Printf("TUN 路由 %s 被改到 %s，删除后重装到 %s", cidr, old.Iface, ifName)
			if out, err := runDarwinRoute("-n", "delete", "-net", ip, "-netmask", mask); err != nil && !routeNotInTable(out) {
				return added, fmt.Errorf("route delete %s: %w", cidr, err)
			}
		}
		if out, err := runDarwinRoute("-n", "add", "-net", ip, "-netmask", mask, "-interface", ifName); err != nil {
			if routeExists(out) {
				continue
			}
			return added, fmt.Errorf("route add %s: %w", cidr, err)
		}
		added++
	}
	return added, nil
}

// darwinRoutesOwnedBy 判断当前内核里所有 TUN 捕获路由是否都指向本机 ifName（未被外部 VPN 占用）。
func darwinRoutesOwnedBy(ifName string, routes []string) bool {
	if ifName == "" || len(routes) == 0 {
		return false
	}
	table, err := fetchDarwinRoutes()
	if err != nil {
		return false
	}
	for _, cidr := range routes {
		dst, ok := parseRoutePrefix(cidr)
		if !ok || planDarwinTUNRoute(table, dst, ifName) != tunRouteKeep {
			return false
		}
	}
	return true
}

func removeDarwinRoutes(ifName string, routes []string) error {
	for _, cidr := range routes {
		ip, prefix, ok := strings.Cut(cidr, "/")
		if !ok {
			continue
		}
		mask := cidrMask(prefix)
		if mask == "" {
			continue
		}
		cmd := exec.Command("/sbin/route", "-n", "delete", "-net", ip, "-netmask", mask, "-interface", ifName)
		_ = cmd.Run()
	}
	_ = ifName
	return nil
}

func cidrMask(prefix string) string {
	switch prefix {
	case "8":
		return "255.0.0.0"
	case "12":
		return "255.240.0.0"
	case "16":
		return "255.255.0.0"
	case "7":
		return "254.0.0.0"
	case "6":
		return "252.0.0.0"
	case "5":
		return "248.0.0.0"
	case "4":
		return "240.0.0.0"
	case "3":
		return "224.0.0.0"
	case "2":
		return "192.0.0.0"
	case "1":
		return "128.0.0.0"
	default:
		return ""
	}
}

func closeFD(fd int) error { return unix.Close(fd) }

func unixRights(fd int) []byte {
	return unix.UnixRights(fd)
}
