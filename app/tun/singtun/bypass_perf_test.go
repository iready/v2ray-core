package singtun

import (
	"context"
	"fmt"
	"net/netip"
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
	c.mu.RLock()
	n := len(c.entries)
	c.mu.RUnlock()
	if n > bypassDecisionCacheMaxEntries {
		t.Fatalf("cache grew to %d > max %d", n, bypassDecisionCacheMaxEntries)
	}
}
