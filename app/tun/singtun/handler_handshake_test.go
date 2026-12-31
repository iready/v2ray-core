package singtun

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"testing"
	"time"

	stun "github.com/sagernet/sing-tun"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

type handshakeConn struct {
	net.Conn
	called bool
	err    error
}

func (c *handshakeConn) HandshakeSuccess() error {
	c.called = true
	return c.err
}

func TestAcceptTUNHandshake(t *testing.T) {
	c := &handshakeConn{}
	if err := acceptTUNHandshake(c); err != nil {
		t.Fatal(err)
	}
	if !c.called {
		t.Fatal("expected handshake before outbound dial")
	}
	if err := acceptTUNHandshake(&struct{ net.Conn }{}); err != nil {
		t.Fatal(err)
	}
}

func TestHandlerBeginCloseDrainsAndRejectsNewConnections(t *testing.T) {
	h := NewHandler(context.Background(), nil, nil, nil, nil, ConfigInput{Tag: "tun-in"}, nil, nil, nil)
	if !h.tryTrackConn() {
		t.Fatal("expected tryTrackConn to succeed before BeginClose")
	}

	released := make(chan struct{})
	go func() {
		time.Sleep(30 * time.Millisecond)
		h.releaseConn()
		close(released)
	}()

	h.BeginClose()
	if h.tryTrackConn() {
		t.Fatal("expected tryTrackConn to reject after BeginClose")
	}
	select {
	case <-h.connCtx.Done():
	default:
		t.Fatal("expected connCtx to be cancelled after BeginClose")
	}

	h.WaitConnections(time.Second)
	select {
	case <-released:
	default:
		t.Fatal("expected WaitConnections to wait until tracked connections finish")
	}
}

func TestHandlerOfflineAndConnLimit(t *testing.T) {
	t.Cleanup(func() { SetInterfaceOffline(false) })
	h := NewHandler(context.Background(), nil, nil, nil, nil, ConfigInput{Tag: "tun-in"}, nil, nil, nil)

	SetInterfaceOffline(true)
	if h.tryTrackConn() {
		t.Fatal("expected tryTrackConn to reject while interface offline")
	}
	dest := M.SocksaddrFrom(netip.MustParseAddr("1.1.1.1"), 53)
	if _, err := h.PrepareConnection(N.NetworkUDP, M.Socksaddr{}, dest, nil, 0); !errors.Is(err, stun.ErrDrop) {
		t.Fatalf("expected UDP ErrDrop while offline, got %v", err)
	}
	if _, err := h.PrepareConnection(N.NetworkTCP, M.Socksaddr{}, dest, nil, 0); !errors.Is(err, errInterfaceOffline) {
		t.Fatalf("expected TCP errInterfaceOffline while offline, got %v", err)
	}

	SetInterfaceOffline(false)
	h.liveConns.Store(maxLiveTUNConns)
	if h.tryTrackConn() {
		t.Fatal("expected tryTrackConn to reject when live connection limit reached")
	}
	if got := h.liveConns.Load(); got != maxLiveTUNConns {
		t.Fatalf("rejected connection should not leak liveConns count: got %d want %d", got, maxLiveTUNConns)
	}
	h.liveConns.Store(maxLiveTUNConns - 1)
	if !h.tryTrackConn() {
		t.Fatal("expected tryTrackConn to accept below limit")
	}
	h.releaseConn()
}
