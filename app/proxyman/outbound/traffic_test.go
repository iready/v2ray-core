package outbound

import (
	gonet "net"
	"testing"

	"github.com/v2fly/v2ray-core/v5/main/z/connlog"
	"github.com/v2fly/v2ray-core/v5/transport/internet"
)

func TestWrapConnectionNil(t *testing.T) {
	h := &Handler{}
	baseUp, baseDown, baseActive := connlog.GlobalTrafficTotals()

	if got := h.wrapConnection(nil, true); got != nil {
		t.Fatalf("expected nil, got %T", got)
	}
	up, down, active := h.TrafficStats()
	if up != 0 || down != 0 || active != 0 {
		t.Fatalf("expected zero handler stats, got up=%d down=%d active=%d", up, down, active)
	}
	gUp, gDown, gActive := connlog.GlobalTrafficTotals()
	if gUp != baseUp || gDown != baseDown || gActive != baseActive {
		t.Fatalf("global stats changed on nil wrap: before=(%d,%d,%d) after=(%d,%d,%d)",
			baseUp, baseDown, baseActive, gUp, gDown, gActive)
	}
}

func TestWrapConnectionGlobalAndIdempotentClose(t *testing.T) {
	h := &Handler{}
	baseUp, baseDown, baseActive := connlog.GlobalTrafficTotals()

	client, server := gonet.Pipe()
	defer server.Close()

	wrapped := h.wrapConnection(client, true)
	statConn, ok := wrapped.(*internet.StatCouterConnection)
	if !ok {
		t.Fatalf("expected *internet.StatCouterConnection, got %T", wrapped)
	}

	if _, _, active := h.TrafficStats(); active != 1 {
		t.Fatalf("expected handler active=1, got %d", active)
	}
	if _, _, gActive := connlog.GlobalTrafficTotals(); gActive != baseActive+1 {
		t.Fatalf("expected global active delta=1, got %d", gActive-baseActive)
	}

	done := make(chan struct{})
	go func() {
		defer close(done)
		buf := make([]byte, 16)
		if _, err := server.Read(buf); err != nil {
			t.Errorf("server read failed: %v", err)
			return
		}
		if _, err := server.Write([]byte("world!")); err != nil {
			t.Errorf("server write failed: %v", err)
		}
	}()

	if _, err := statConn.Write([]byte("hello")); err != nil {
		t.Fatalf("wrapped write failed: %v", err)
	}
	buf := make([]byte, 16)
	n, err := statConn.Read(buf)
	if err != nil {
		t.Fatalf("wrapped read failed: %v", err)
	}
	if n != 6 {
		t.Fatalf("expected 6 bytes read, got %d", n)
	}
	<-done

	up, down, active := h.TrafficStats()
	if up != 5 || down != 6 || active != 1 {
		t.Fatalf("unexpected handler stats: up=%d down=%d active=%d", up, down, active)
	}
	gUp, gDown, gActive := connlog.GlobalTrafficTotals()
	if gUp-baseUp != 5 || gDown-baseDown != 6 || gActive-baseActive != 1 {
		t.Fatalf("unexpected global deltas: up=%d down=%d active=%d",
			gUp-baseUp, gDown-baseDown, gActive-baseActive)
	}

	// Repeated Close() must be idempotent and never drive activeConns negative.
	for i := 0; i < 3; i++ {
		if err := statConn.Close(); err != nil {
			t.Fatalf("close #%d failed: %v", i+1, err)
		}
	}
	if _, _, active = h.TrafficStats(); active != 0 {
		t.Fatalf("expected handler active=0 after repeated Close, got %d", active)
	}
	if _, _, gActive = connlog.GlobalTrafficTotals(); gActive != baseActive {
		t.Fatalf("expected global active delta=0 after repeated Close, got %d", gActive-baseActive)
	}
}

func TestWrapConnectionLocalOnlyNoGlobalDoubleCount(t *testing.T) {
	h := &Handler{}
	baseUp, baseDown, baseActive := connlog.GlobalTrafficTotals()

	client, server := gonet.Pipe()
	defer server.Close()

	wrapped := h.wrapConnection(client, false)
	defer wrapped.Close()

	done := make(chan struct{})
	go func() {
		defer close(done)
		buf := make([]byte, 16)
		_, _ = server.Read(buf)
		_, _ = server.Write([]byte("pong"))
	}()

	if _, err := wrapped.Write([]byte("ping123")); err != nil {
		t.Fatalf("write failed: %v", err)
	}
	buf := make([]byte, 16)
	if _, err := wrapped.Read(buf); err != nil {
		t.Fatalf("read failed: %v", err)
	}
	<-done

	up, down, active := h.TrafficStats()
	if up != 7 || down != 4 || active != 1 {
		t.Fatalf("unexpected handler stats: up=%d down=%d active=%d", up, down, active)
	}
	gUp, gDown, gActive := connlog.GlobalTrafficTotals()
	if gUp != baseUp || gDown != baseDown || gActive != baseActive {
		t.Fatalf("countGlobal=false mutated global stats: before=(%d,%d,%d) after=(%d,%d,%d)",
			baseUp, baseDown, baseActive, gUp, gDown, gActive)
	}

	_ = wrapped.Close()
	_ = wrapped.Close()
	if _, _, active = h.TrafficStats(); active != 0 {
		t.Fatalf("expected handler active=0 after close, got %d", active)
	}
	if _, _, gActive = connlog.GlobalTrafficTotals(); gActive != baseActive {
		t.Fatalf("countGlobal=false close mutated global activeConns: before=%d after=%d", baseActive, gActive)
	}
}
