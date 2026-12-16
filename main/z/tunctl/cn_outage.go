package tunctl

import (
	"context"
	"log"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/v2fly/v2ray-core/v5/main/z/rvstore"
)

// 国内主流 HTTPS，用来区分「控制面掉了」和「整机没网」。
var cnOutageTargets = []string{
	"www.baidu.com:443",
	"www.qq.com:443",
	"www.taobao.com:443",
}

const (
	cnOutageTimeout = 1500 * time.Millisecond
	cnOutageMinFail = 2
)

var (
	physicalDNSMu sync.RWMutex
	physicalDNS   []string
)

// SetPhysicalDNS 设置物理网卡直连解析使用的 DNS 服务器列表（仅保留 IP 字面量，防止拨号时触发自引用 DNS 死锁）。
func SetPhysicalDNS(servers []string) {
	normalized := normalizePhysicalDNSServers(servers)
	physicalDNSMu.Lock()
	physicalDNS = normalized
	physicalDNSMu.Unlock()
}

func physicalDNSServers() []string {
	physicalDNSMu.RLock()
	list := append([]string(nil), physicalDNS...)
	physicalDNSMu.RUnlock()
	if len(list) > 0 {
		return list
	}
	return normalizePhysicalDNSServers(rvstore.CNResolverHosts(nil))
}

// PhysicalDNSList 返回当前物理网卡直连解析使用的 DNS 服务器列表（host:port）。
func PhysicalDNSList() []string {
	return physicalDNSServers()
}

// PrimaryPhysicalDNS 返回优先使用的物理直连 DNS 地址（host:port）。
func PrimaryPhysicalDNS() string {
	list := physicalDNSServers()
	if len(list) == 0 {
		return ""
	}
	return list[0]
}

func normalizePhysicalDNSServers(servers []string) []string {
	seen := make(map[string]struct{}, len(servers))
	out := make([]string, 0, len(servers))
	for _, raw := range servers {
		s := strings.TrimSpace(raw)
		if s == "" {
			continue
		}
		host, _, err := net.SplitHostPort(s)
		if err != nil {
			host = s
			s = net.JoinHostPort(host, "53")
		}
		if net.ParseIP(host) == nil {
			continue
		}
		if _, ok := seen[s]; ok {
			continue
		}
		seen[s] = struct{}{}
		out = append(out, s)
	}
	return out
}

// DomesticMassOutage 并行探测国内主流站；至少 2 个失败才算大面积断网。
// 解析直连物理 DNS、出站绑物理网卡，不经 TUN / 系统 127.0.0.1 DNS。
func DomesticMassOutage() bool {
	n := len(cnOutageTargets)
	var okN atomic.Int32
	var wg sync.WaitGroup
	for _, target := range cnOutageTargets {
		wg.Add(1)
		go func(target string) {
			defer wg.Done()
			if probeCNTarget(target) {
				okN.Add(1)
			}
		}(target)
	}
	wg.Wait()
	ok := int(okN.Load())
	fail := n - ok
	if fail >= cnOutageMinFail {
		log.Printf("国内连通性 %d/%d 失败，视为大面积断网", fail, n)
		return true
	}
	return false
}

func domesticOutageByCounts(ok, n int) bool {
	return n-ok >= cnOutageMinFail
}

func probeCNTarget(target string) bool {
	ctx, cancel := context.WithTimeout(context.Background(), cnOutageTimeout)
	defer cancel()
	host, port, err := net.SplitHostPort(target)
	if err != nil {
		return false
	}
	ip, err := resolveCNHost(ctx, host)
	if err != nil || ip == "" {
		return false
	}
	d := net.Dialer{Timeout: cnOutageTimeout, Control: bindPhysicalControl}
	c, err := d.DialContext(ctx, "tcp", net.JoinHostPort(ip, port))
	if err != nil {
		return false
	}
	_ = c.Close()
	return true
}

func resolvePhysicalHost(ctx context.Context, ipNetwork, host string) (string, error) {
	if ipNetwork == "" {
		ipNetwork = "ip"
	}
	var lastErr error
	for _, server := range physicalDNSServers() {
		r := &net.Resolver{
			PreferGo: true,
			Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
				d := net.Dialer{Timeout: cnOutageTimeout, Control: bindPhysicalControl}
				return d.DialContext(ctx, network, server)
			},
		}
		ips, err := r.LookupIP(ctx, ipNetwork, host)
		if err == nil && len(ips) > 0 {
			return ips[0].String(), nil
		}
		if err != nil {
			lastErr = err
		}
	}
	return "", lastErr
}

func resolveCNHost(ctx context.Context, host string) (string, error) {
	return resolvePhysicalHost(ctx, "ip4", host)
}

func bindPhysicalControl(network, address string, c syscall.RawConn) error {
	iface := getDialBindIface()
	if iface == "" {
		return nil
	}
	var bindErr error
	err := c.Control(func(fd uintptr) {
		bindErr = bindOutboundToInterface(network, address, fd, iface)
	})
	if err != nil {
		return err
	}
	return bindErr
}
