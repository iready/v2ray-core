package singtun

import (
	"net/netip"
	"sync"
	"time"
)

const (
	bypassDecisionCacheTTL             = 10 * time.Minute
	bypassDecisionCacheMaxEntries      = 8192
	bypassCacheShards                  = 16
	bypassDecisionCacheShardMaxEntries = bypassDecisionCacheMaxEntries / bypassCacheShards
)

type bypassCacheShard struct {
	mu      sync.RWMutex
	entries map[netip.Addr]bypassDecisionEntry
}

type bypassDecisionCache struct {
	shards [bypassCacheShards]bypassCacheShard
}

type bypassDecisionEntry struct {
	bypass    bool
	expirySec int64
}

var globalBypassCache bypassDecisionCache

func bypassCacheShardIndex(addr netip.Addr) int {
	b := addr.As16()
	var h uint64 = 14695981039346656037
	for _, v := range b {
		h ^= uint64(v)
		h *= 1099511628211
	}
	return int(h & (bypassCacheShards - 1))
}

func (c *bypassDecisionCache) lookup(addr netip.Addr) (bypass bool, ok bool) {
	if !addr.IsValid() {
		return false, false
	}
	s := &c.shards[bypassCacheShardIndex(addr)]
	nowSec := coarseNowSec()
	s.mu.RLock()
	entry, found := s.entries[addr]
	s.mu.RUnlock()
	if !found {
		return false, false
	}
	if nowSec > entry.expirySec {
		s.mu.Lock()
		if e, still := s.entries[addr]; still && nowSec > e.expirySec {
			delete(s.entries, addr)
		}
		s.mu.Unlock()
		return false, false
	}
	return entry.bypass, true
}

func (c *bypassDecisionCache) store(addr netip.Addr, bypass bool) {
	if !addr.IsValid() {
		return
	}
	s := &c.shards[bypassCacheShardIndex(addr)]
	nowSec := coarseNowSec()
	s.mu.Lock()
	if s.entries == nil {
		s.entries = make(map[netip.Addr]bypassDecisionEntry)
	} else if _, exists := s.entries[addr]; !exists && len(s.entries) >= bypassDecisionCacheShardMaxEntries {
		for k, e := range s.entries {
			if nowSec > e.expirySec {
				delete(s.entries, k)
			}
		}
		if len(s.entries) >= bypassDecisionCacheShardMaxEntries {
			s.entries = make(map[netip.Addr]bypassDecisionEntry, bypassDecisionCacheShardMaxEntries/4)
		}
	}
	s.entries[addr] = bypassDecisionEntry{
		bypass:    bypass,
		expirySec: nowSec + int64(bypassDecisionCacheTTL/time.Second),
	}
	s.mu.Unlock()
}

func (c *bypassDecisionCache) clear() {
	for i := range c.shards {
		s := &c.shards[i]
		s.mu.Lock()
		s.entries = nil
		s.mu.Unlock()
	}
}

// ClearBypassDecisionCache 在 TUN 重连或配置变更时清空直连决策缓存。
func ClearBypassDecisionCache() {
	globalBypassCache.clear()
}
