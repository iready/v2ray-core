package singtun

import (
	"context"
	"testing"
	"time"

	"github.com/v2fly/v2ray-core/v5/common/log"
	v2net "github.com/v2fly/v2ray-core/v5/common/net"
)

func TestRateMeterShortBurst(t *testing.T) {
	t0 := time.Unix(1700000000, 0)
	m := newRateMeter(t0)
	m.add(300*1024, t0.Add(200*time.Millisecond))
	total, peak := m.finish(500 * time.Millisecond)
	if total != 300*1024 {
		t.Fatalf("total=%d want %d", total, 300*1024)
	}
	wantPeak := uint64(600 * 1024)
	if peak != wantPeak {
		t.Fatalf("peak=%d want %d", peak, wantPeak)
	}
}

func TestRateMeterPeakAcrossIdleKeepAlive(t *testing.T) {
	t0 := time.Unix(1700000000, 0)
	m := newRateMeter(t0)
	m.add(100*1024, t0.Add(100*time.Millisecond))
	m.add(400*1024, t0.Add(1200*time.Millisecond))
	m.add(150*1024, t0.Add(1800*time.Millisecond))
	m.add(1024, t0.Add(60*time.Second))

	total, peak := m.finish(61 * time.Second)
	wantTotal := uint64(650*1024 + 1024)
	if total != wantTotal {
		t.Fatalf("total=%d want %d", total, wantTotal)
	}
	wantPeak := uint64(550 * 1024)
	if peak != wantPeak {
		t.Fatalf("peak=%d want %d", peak, wantPeak)
	}
}

func TestFlowTargetPrefersSniffedAccessMessage(t *testing.T) {
	rawDest := v2net.TCPDestination(v2net.ParseAddress("198.18.0.54"), 443)
	if got := flowTarget(context.Background(), rawDest); got != "tcp:198.18.0.54:443" {
		t.Fatalf("fallback target=%q", got)
	}
	sniffed := v2net.TCPDestination(v2net.DomainAddress("www.google.com"), 443)
	ctx := log.ContextWithAccessMessage(context.Background(), &log.AccessMessage{
		To: sniffed,
	})
	if got := flowTarget(ctx, rawDest); got != "tcp:www.google.com:443" {
		t.Fatalf("sniffed target=%q want tcp:www.google.com:443", got)
	}
}
