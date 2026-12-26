package singtun

import (
	"context"
	"errors"
	"net/netip"
	"testing"

	stun "github.com/sagernet/sing-tun"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/v2fly/v2ray-core/v5/features/routing"
)

type stubRoute struct {
	routing.Route
	tag string
}

func (r stubRoute) GetOutboundTag() string { return r.tag }

type stubRouter struct {
	routing.Router
	pick func(ctx routing.Context) string
}

func (r *stubRouter) PickRoute(ctx routing.Context) (routing.Route, error) {
	return stubRoute{tag: r.pick(ctx)}, nil
}

func TestPrepareConnectionRejectsBlockedQUICWithICMP(t *testing.T) {
	src := M.SocksaddrFrom(netip.MustParseAddr("100.127.0.1"), 54321)
	fakeDst443 := M.SocksaddrFrom(netip.MustParseAddr("198.18.0.5"), 443)
	fakeDst53 := M.SocksaddrFrom(netip.MustParseAddr("198.18.0.5"), 53)

	for _, blockTag := range []string{"block", "blackhole"} {
		h := NewHandler(context.Background(), nil, &stubRouter{
			pick: func(_ routing.Context) string { return blockTag },
		}, nil, nil, ConfigInput{Tag: "tun-in"}, nil, nil, nil)

		_, err := h.PrepareConnection(N.NetworkUDP, src, fakeDst443, nil, 0)
		if !errors.Is(err, errRejectQUIC) {
			t.Fatalf("tag=%s port=443: got err=%v, want errRejectQUIC", blockTag, err)
		}
		if errors.Is(err, stun.ErrDrop) {
			t.Fatalf("tag=%s port=443: must not return stun.ErrDrop (which suppresses ICMP unreachable)", blockTag)
		}

		// Non-443 UDP to FakeDNS IP must still pass to userspace (err == nil).
		if _, err := h.PrepareConnection(N.NetworkUDP, src, fakeDst53, nil, 0); err != nil {
			t.Fatalf("tag=%s port=53: got err=%v, want nil", blockTag, err)
		}
	}

	// Allowed outbound (proxy/direct) must not reject QUIC.
	for _, allowTag := range []string{"proxy", "direct"} {
		h := NewHandler(context.Background(), nil, &stubRouter{
			pick: func(_ routing.Context) string { return allowTag },
		}, nil, nil, ConfigInput{Tag: "tun-in"}, nil, nil, nil)

		if _, err := h.PrepareConnection(N.NetworkUDP, src, fakeDst443, nil, 0); err != nil {
			t.Fatalf("tag=%s port=443: got err=%v, want nil", allowTag, err)
		}
	}
}
