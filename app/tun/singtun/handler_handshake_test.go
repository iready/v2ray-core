package singtun

import (
	"context"
	"net"
	"testing"
	"time"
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
		h.connWG.Done()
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
