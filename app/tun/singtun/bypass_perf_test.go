package singtun

import (
	"context"
	"fmt"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestBypassDNSCacheNonBlockingAndSingleflight(t *testing.T) {
	gate := make(chan struct{})
	var calls atomic.Int32
	cache := &bypassDNSCache{
		lookupFunc: func(ctx context.Context, host string) ([]netip.Addr, error) {
			calls.Add(1)
			select {
			case <-gate:
				return []netip.Addr{netip.MustParseAddr("119.29.29.29")}, nil
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		},
	}

	// Cold miss must return immediately without waiting for lookupFunc.
	start := time.Now()
	for i := 0; i < 8; i++ {
		if addrs := cache.resolve("example.com"); len(addrs) != 0 {
			t.Fatalf("expected cold miss nil, got %v", addrs)
		}
	}
	if elapsed := time.Since(start); elapsed > 50*time.Millisecond {
		t.Fatalf("resolve blocked for %s, expected non-blocking", elapsed)
	}
	// Let the singleflight goroutine start before releasing gate.
	deadline := time.Now().Add(time.Second)
	for calls.Load() == 0 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if got := calls.Load(); got != 1 {
		t.Fatalf("expected singleflight calls=1, got %d", got)
	}

	close(gate)
	deadline = time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		if addrs := cache.resolve("example.com"); len(addrs) == 1 && addrs[0] == netip.MustParseAddr("119.29.29.29") {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("cached entry did not populate in time")
}

func TestBypassDecisionCacheBounded(t *testing.T) {
	c := &bypassDecisionCache{}
	for i := 0; i < bypassDecisionCacheMaxEntries+500; i++ {
		a := byte((i >> 8) & 0xff)
		b := byte(i & 0xff)
		addr := netip.MustParseAddr(fmt.Sprintf("203.%d.%d.1", a%250+1, b))
		c.store(addr, i%2 == 0)
	}
	total := 0
	nonEmptyShards := 0
	for i := range c.shards {
		s := &c.shards[i]
		s.mu.RLock()
		n := len(s.entries)
		s.mu.RUnlock()
		if n > bypassDecisionCacheShardMaxEntries {
			t.Fatalf("shard %d grew to %d > max %d", i, n, bypassDecisionCacheShardMaxEntries)
		}
		if n > 0 {
			nonEmptyShards++
		}
		total += n
	}
	if total > bypassDecisionCacheMaxEntries {
		t.Fatalf("cache grew to %d > max %d", total, bypassDecisionCacheMaxEntries)
	}
	if nonEmptyShards != bypassCacheShards {
		t.Fatalf("expected all %d shards populated, got %d", bypassCacheShards, nonEmptyShards)
	}
}

func TestBypassDecisionCacheConcurrentShards(t *testing.T) {
	c := &bypassDecisionCache{}
	const goroutines = 16
	const perGoroutine = 256
	var wg sync.WaitGroup
	wg.Add(goroutines)
	for g := 0; g < goroutines; g++ {
		g := g
		go func() {
			defer wg.Done()
			for i := 0; i < perGoroutine; i++ {
				addr := netip.MustParseAddr(fmt.Sprintf("198.18.%d.%d", g, i))
				want := (g+i)%2 == 0
				c.store(addr, want)
				if got, ok := c.lookup(addr); ok && got != want {
					t.Errorf("addr %s: got %v, want %v", addr, got, want)
				}
			}
		}()
	}
	wg.Wait()

	// Invalid addresses must never be stored or hit.
	c.store(netip.Addr{}, true)
	if _, ok := c.lookup(netip.Addr{}); ok {
		t.Fatalf("invalid addr unexpectedly hit cache")
	}

	total := 0
	for i := range c.shards {
		s := &c.shards[i]
		s.mu.RLock()
		n := len(s.entries)
		s.mu.RUnlock()
		if n > bypassDecisionCacheShardMaxEntries {
			t.Fatalf("shard %d exceeded cap: %d > %d", i, n, bypassDecisionCacheShardMaxEntries)
		}
		total += n
	}
	if total == 0 {
		t.Fatalf("expected populated cache after concurrent stores")
	}
}

func TestBypassDecisionCacheExpiryEviction(t *testing.T) {
	c := &bypassDecisionCache{}
	nowSec := coarseNowSec()
	expiredAddr := netip.MustParseAddr("198.51.100.1")
	c.store(expiredAddr, true)
	sIdx := bypassCacheShardIndex(expiredAddr)
	s := &c.shards[sIdx]
	s.mu.Lock()
	s.entries[expiredAddr] = bypassDecisionEntry{bypass: true, expirySec: nowSec - 1}
	s.mu.Unlock()

	if _, ok := c.lookup(expiredAddr); ok {
		t.Fatalf("expected expired entry miss")
	}
	s.mu.RLock()
	_, stillPresent := s.entries[expiredAddr]
	s.mu.RUnlock()
	if stillPresent {
		t.Fatalf("expected expired entry deleted on lookup")
	}

	// Fill target shard with expired entries plus one live entry, then store a new address.
	// Sweeping expired entries should free capacity without dropping the live entry.
	targetIdx := 0
	targetShard := &c.shards[targetIdx]
	var liveAddr netip.Addr
	var extraAddr netip.Addr
	targetShard.mu.Lock()
	targetShard.entries = make(map[netip.Addr]bypassDecisionEntry, bypassDecisionCacheShardMaxEntries)
	for a := 1; a <= 250 && len(targetShard.entries) < bypassDecisionCacheShardMaxEntries; a++ {
		for b := 0; b <= 255 && len(targetShard.entries) < bypassDecisionCacheShardMaxEntries; b++ {
			addr := netip.MustParseAddr(fmt.Sprintf("203.0.%d.%d", a, b))
			if bypassCacheShardIndex(addr) != targetIdx {
				continue
			}
			if !liveAddr.IsValid() {
				liveAddr = addr
				targetShard.entries[addr] = bypassDecisionEntry{bypass: true, expirySec: nowSec + 60}
			} else {
				targetShard.entries[addr] = bypassDecisionEntry{bypass: false, expirySec: nowSec - 1}
			}
		}
	}
	for b := 0; b <= 255 && !extraAddr.IsValid(); b++ {
		addr := netip.MustParseAddr(fmt.Sprintf("192.0.2.%d", b))
		if bypassCacheShardIndex(addr) == targetIdx {
			extraAddr = addr
		}
	}
	targetShard.mu.Unlock()

	if !liveAddr.IsValid() || !extraAddr.IsValid() {
		t.Fatalf("failed to generate test addresses for shard %d", targetIdx)
	}

	c.store(extraAddr, true)
	if got, ok := c.lookup(liveAddr); !ok || !got {
		t.Fatalf("expected live entry preserved after expired sweep, got (%v, %v)", got, ok)
	}
	if got, ok := c.lookup(extraAddr); !ok || !got {
		t.Fatalf("expected newly stored entry present, got (%v, %v)", got, ok)
	}
	targetShard.mu.RLock()
	n := len(targetShard.entries)
	targetShard.mu.RUnlock()
	if n != 2 {
		t.Fatalf("expected 2 entries after sweeping expired ones, got %d", n)
	}
}

func TestBypassDecisionCacheClear(t *testing.T) {
	t.Cleanup(ClearBypassDecisionCache)
	ClearBypassDecisionCache()

	for i := 0; i < 64; i++ {
		addr := netip.MustParseAddr(fmt.Sprintf("198.19.0.%d", i))
		globalBypassCache.store(addr, true)
	}
	ClearBypassDecisionCache()

	for i := range globalBypassCache.shards {
		s := &globalBypassCache.shards[i]
		s.mu.RLock()
		n := len(s.entries)
		s.mu.RUnlock()
		if n != 0 {
			t.Fatalf("shard %d not empty after clear: %d", i, n)
		}
	}
	if _, ok := globalBypassCache.lookup(netip.MustParseAddr("198.19.0.1")); ok {
		t.Fatalf("expected miss after ClearBypassDecisionCache")
	}
}
