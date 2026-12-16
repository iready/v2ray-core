package singtun

import (
	"context"
	"net"
	"net/netip"
	"strings"
	"sync"
	"time"
)

const (
	bypassDNSCacheTTL          = 5 * time.Minute
	bypassDNSRefreshTimeout    = 2 * time.Second
	bypassDNSFailureCooldown   = 15 * time.Second
)

type bypassDNSCache struct {
	mu         sync.RWMutex
	entries    map[string]bypassDNSEntry
	inFlight   map[string]struct{}
	lookupFunc func(ctx context.Context, host string) ([]netip.Addr, error)
}

type bypassDNSEntry struct {
	addrs  []netip.Addr
	expiry time.Time
}

func (c *bypassDNSCache) lookup(host string) (addrs []netip.Addr, fresh bool) {
	now := time.Now()
	c.mu.RLock()
	entry, ok := c.entries[host]
	c.mu.RUnlock()
	if !ok {
		return nil, false
	}
	return entry.addrs, now.Before(entry.expiry)
}

func (c *bypassDNSCache) store(host string, addrs []netip.Addr) {
	c.storeWithTTL(host, addrs, bypassDNSCacheTTL)
}

func (c *bypassDNSCache) storeWithTTL(host string, addrs []netip.Addr, ttl time.Duration) {
	copied := append([]netip.Addr(nil), addrs...)
	c.mu.Lock()
	if c.entries == nil {
		c.entries = make(map[string]bypassDNSEntry)
	}
	c.entries[host] = bypassDNSEntry{addrs: copied, expiry: time.Now().Add(ttl)}
	c.mu.Unlock()
}

func (c *bypassDNSCache) deferRetry(host string, cooldown time.Duration) {
	c.mu.Lock()
	if c.entries == nil {
		c.entries = make(map[string]bypassDNSEntry)
	}
	prev := c.entries[host]
	prev.expiry = time.Now().Add(cooldown)
	c.entries[host] = prev
	c.mu.Unlock()
}

// resolve 从缓存无阻塞读取绕行域名 IP（stale-while-revalidate）；过期或未命中时仅在后台单飞刷新。
func (c *bypassDNSCache) resolve(host string) []netip.Addr {
	host = strings.TrimSpace(host)
	if host == "" {
		return nil
	}
	addrs, fresh := c.lookup(host)
	if !fresh {
		c.triggerRefresh(host)
	}
	return addrs
}

func (c *bypassDNSCache) triggerRefresh(host string) {
	host = strings.TrimSpace(host)
	if host == "" {
		return
	}
	c.mu.Lock()
	if c.entries != nil {
		if entry, ok := c.entries[host]; ok && time.Now().Before(entry.expiry) {
			c.mu.Unlock()
			return
		}
	}
	if c.inFlight == nil {
		c.inFlight = make(map[string]struct{})
	}
	if _, running := c.inFlight[host]; running {
		c.mu.Unlock()
		return
	}
	c.inFlight[host] = struct{}{}
	lookupFn := c.lookupFunc
	c.mu.Unlock()

	go func() {
		defer func() {
			c.mu.Lock()
			delete(c.inFlight, host)
			c.mu.Unlock()
		}()
		ctx, cancel := context.WithTimeout(context.Background(), bypassDNSRefreshTimeout)
		defer cancel()
		var (
			addrs []netip.Addr
			err   error
		)
		if lookupFn != nil {
			addrs, err = lookupFn(ctx, host)
		} else {
			addrs, err = defaultBypassLookup(ctx, host)
		}
		if err == nil && len(addrs) > 0 {
			c.store(host, addrs)
			return
		}
		c.deferRetry(host, bypassDNSFailureCooldown)
	}()
}

func defaultBypassLookup(ctx context.Context, host string) ([]netip.Addr, error) {
	ips, err := net.DefaultResolver.LookupIP(ctx, "ip", host)
	if err != nil {
		return nil, err
	}
	addrs := make([]netip.Addr, 0, len(ips))
	for _, ip := range ips {
		if parsed, ok := netip.AddrFromSlice(ip); ok {
			addrs = append(addrs, parsed.Unmap())
		}
	}
	return addrs, nil
}
