package wire

import (
	"context"
	"errors"
	"net"
	"testing"
)

func TestDialContextUsesCustomNetDial(t *testing.T) {
	sentinel := errors.New("custom dial invoked")
	var gotAddr string
	_, err := DialContext(context.Background(), "ws://43.242.200.48:18849/rpc", "tok", "sig", nil, func(ctx context.Context, network, addr string) (net.Conn, error) {
		gotAddr = addr
		return nil, sentinel
	})
	if !errors.Is(err, sentinel) {
		t.Fatalf("expected sentinel error, got %v", err)
	}
	if gotAddr != "43.242.200.48:18849" {
		t.Fatalf("expected addr 43.242.200.48:18849, got %q", gotAddr)
	}
}
