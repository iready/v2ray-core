package localadmin

import (
	"sync"
	"time"

	"github.com/v2fly/v2ray-core/v5/main/z/connlog"
)

const trafficHistorySlots = 60

// TrafficSample 1Hz 全局物理出站速率采样点。
type TrafficSample struct {
	At      int64  `json:"at"`
	UpBPS   uint64 `json:"up_bps"`
	DownBPS uint64 `json:"down_bps"`
}

type trafficTelemetry struct {
	upBytes     uint64
	downBytes   uint64
	activeConns int
	upBPS       uint64
	downBPS     uint64
	history     []TrafficSample
}

type trafficRingSampler struct {
	once    sync.Once
	mu      sync.Mutex
	lastAt  time.Time
	lastUp  uint64
	lastDn  uint64
	lastUpR uint64
	lastDnR uint64
	ring    [trafficHistorySlots]TrafficSample
	head    int // next write position
	count   int
}

var defaultTrafficSampler trafficRingSampler

func (s *trafficRingSampler) start() {
	s.once.Do(func() {
		now := time.Now()
		up, dn, _ := connlog.GlobalTrafficTotals()
		s.mu.Lock()
		s.lastAt = now
		s.lastUp = up
		s.lastDn = dn
		s.mu.Unlock()
		go s.run()
	})
}

func (s *trafficRingSampler) run() {
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	for now := range ticker.C {
		s.record(now)
	}
}

func (s *trafficRingSampler) record(now time.Time) {
	up, dn, _ := connlog.GlobalTrafficTotals()
	s.mu.Lock()
	defer s.mu.Unlock()

	elapsed := now.Sub(s.lastAt).Seconds()
	var upBPS, dnBPS uint64
	if elapsed > 0 {
		if up >= s.lastUp {
			upBPS = uint64(float64(up-s.lastUp) / elapsed)
		}
		if dn >= s.lastDn {
			dnBPS = uint64(float64(dn-s.lastDn) / elapsed)
		}
	}
	s.lastAt = now
	s.lastUp = up
	s.lastDn = dn
	s.lastUpR = upBPS
	s.lastDnR = dnBPS

	s.ring[s.head] = TrafficSample{
		At:      now.UnixMilli(),
		UpBPS:   upBPS,
		DownBPS: dnBPS,
	}
	s.head = (s.head + 1) % trafficHistorySlots
	if s.count < trafficHistorySlots {
		s.count++
	}
}

func currentTrafficTelemetry() trafficTelemetry {
	defaultTrafficSampler.start()
	up, dn, active := connlog.GlobalTrafficTotals()

	defaultTrafficSampler.mu.Lock()
	defer defaultTrafficSampler.mu.Unlock()

	history := make([]TrafficSample, 0, defaultTrafficSampler.count)
	start := (defaultTrafficSampler.head - defaultTrafficSampler.count + trafficHistorySlots) % trafficHistorySlots
	for i := 0; i < defaultTrafficSampler.count; i++ {
		history = append(history, defaultTrafficSampler.ring[(start+i)%trafficHistorySlots])
	}
	return trafficTelemetry{
		upBytes:     up,
		downBytes:   dn,
		activeConns: int(active),
		upBPS:       defaultTrafficSampler.lastUpR,
		downBPS:     defaultTrafficSampler.lastDnR,
		history:     history,
	}
}
