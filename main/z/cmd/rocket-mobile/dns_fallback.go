package main

import (
	"context"
	"encoding/json"
	"errors"
	"log"
	"net"
	"os"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	pb "github.com/v2fly/v2ray-core/v5/main/z/proto"
)

const (
	defaultFallbackDNS     = "223.5.5.5:53,119.29.29.29:53"
	fallbackDNSDialTimeout = 1200 * time.Millisecond
	outboundDNSCacheTTL    = 5 * time.Minute
	outboundDNSLookupLimit = 6
	outboundDNSTimeout     = 2000 * time.Millisecond
)

type cachedHostEntry struct {
	ips       []string
	expiresAt time.Time
}

var outboundDNSCache = struct {
	mu      sync.RWMutex
	entries map[string]cachedHostEntry
}{
	entries: make(map[string]cachedHostEntry),
}

// flushOutboundDNSCache clears all cached outbound domain pre-resolution entries.
func flushOutboundDNSCache() {
	outboundDNSCache.mu.Lock()
	outboundDNSCache.entries = make(map[string]cachedHostEntry)
	outboundDNSCache.mu.Unlock()
}

// resolveOutboundHosts extracts remote proxy outbound hostnames from items,
// reuses non-expired cache entries, and concurrently resolves missing domains
// (IPv4 sorted before IPv6). Lookup failures are silently skipped.
func resolveOutboundHosts(ctx context.Context, items []*pb.ConfigItem) map[string][]string {
	if len(items) == 0 {
		return nil
	}
	seen := make(map[string]struct{})
	var domains []string
	for _, item := range items {
		if item == nil || strings.TrimSpace(item.Config) == "" {
			continue
		}
		var doc map[string]any
		if err := json.Unmarshal([]byte(item.Config), &doc); err != nil || doc == nil {
			continue
		}
		for _, node := range stripSockoptAndExtractNodes(doc) {
			host := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(node.Address), "."))
			if host == "" || host == "localhost" || net.ParseIP(host) != nil {
				continue
			}
			if _, ok := seen[host]; ok {
				continue
			}
			seen[host] = struct{}{}
			domains = append(domains, host)
		}
	}
	if len(domains) == 0 {
		return nil
	}

	now := time.Now()
	result := make(map[string][]string, len(domains))
	var missing []string
	outboundDNSCache.mu.RLock()
	for _, host := range domains {
		if entry, ok := outboundDNSCache.entries[host]; ok && now.Before(entry.expiresAt) && len(entry.ips) > 0 {
			result[host] = append([]string(nil), entry.ips...)
		} else {
			missing = append(missing, host)
		}
	}
	outboundDNSCache.mu.RUnlock()

	if len(missing) == 0 || ctx.Err() != nil {
		if len(result) == 0 {
			return nil
		}
		return result
	}

	sem := make(chan struct{}, outboundDNSLookupLimit)
	var wg sync.WaitGroup
	var resMu sync.Mutex
	resolved := make(map[string][]string, len(missing))

	for _, host := range missing {
		if ctx.Err() != nil {
			break
		}
		host := host
		wg.Add(1)
		go func() {
			defer wg.Done()
			select {
			case sem <- struct{}{}:
				defer func() { <-sem }()
			case <-ctx.Done():
				return
			}
			lookupCtx, cancel := context.WithTimeout(ctx, outboundDNSTimeout)
			defer cancel()
			addrs, err := net.DefaultResolver.LookupIPAddr(lookupCtx, host)
			if err != nil || len(addrs) == 0 {
				return
			}
			ips := sortIPsV4First(addrs)
			if len(ips) == 0 {
				return
			}
			resMu.Lock()
			resolved[host] = ips
			resMu.Unlock()
		}()
	}
	wg.Wait()

	if len(resolved) > 0 {
		expiresAt := time.Now().Add(outboundDNSCacheTTL)
		outboundDNSCache.mu.Lock()
		for host, ips := range resolved {
			cp := append([]string(nil), ips...)
			outboundDNSCache.entries[host] = cachedHostEntry{
				ips:       cp,
				expiresAt: expiresAt,
			}
			result[host] = cp
		}
		outboundDNSCache.mu.Unlock()
	}

	if len(result) == 0 {
		return nil
	}
	return result
}

func sortIPsV4First(addrs []net.IPAddr) []string {
	var v4, v6 []string
	seen := make(map[string]struct{}, len(addrs))
	for _, a := range addrs {
		if a.IP == nil || a.IP.IsUnspecified() {
			continue
		}
		if ip4 := a.IP.To4(); ip4 != nil {
			s := ip4.String()
			if _, ok := seen[s]; !ok {
				seen[s] = struct{}{}
				v4 = append(v4, s)
			}
			continue
		}
		s := a.IP.String()
		if _, ok := seen[s]; !ok {
			seen[s] = struct{}{}
			v6 = append(v6, s)
		}
	}
	return append(v4, v6...)
}

// installAndroidFallbackDNS installs a pure-Go net.DefaultResolver dialing the
// configured DNS servers directly with fast failover (1.2s per server). Android
// typically lacks a readable /etc/resolv.conf, which breaks Go's default resolver.
func installAndroidFallbackDNS(rawServers string) {
	if runtime.GOOS != "android" {
		if f, err := os.Open("/etc/resolv.conf"); err == nil {
			_ = f.Close()
			return
		}
	}
	if strings.TrimSpace(rawServers) == "" {
		rawServers = defaultFallbackDNS
	}
	var servers []string
	for _, part := range strings.Split(rawServers, ",") {
		s := strings.TrimSpace(part)
		if s == "" {
			continue
		}
		if _, _, err := net.SplitHostPort(s); err != nil {
			s = net.JoinHostPort(s, "53")
		}
		servers = append(servers, s)
	}
	if len(servers) == 0 {
		servers = []string{"223.5.5.5:53", "119.29.29.29:53"}
	}
	var idx atomic.Uint32
	net.DefaultResolver = &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			start := int(idx.Add(1)-1) % len(servers)
			var lastErr error
			for i := 0; i < len(servers); i++ {
				if err := ctx.Err(); err != nil {
					return nil, err
				}
				target := servers[(start+i)%len(servers)]
				d := net.Dialer{Timeout: fallbackDNSDialTimeout}
				conn, err := d.DialContext(ctx, network, target)
				if err == nil {
					return conn, nil
				}
				lastErr = err
			}
			if lastErr == nil {
				lastErr = errors.New("no fallback DNS servers available")
			}
			return nil, lastErr
		},
	}
	log.Printf("fallback DNS configured: %v", servers)
}
