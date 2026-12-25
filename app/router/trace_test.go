package router_test

import (
	"context"
	"errors"
	"testing"

	"github.com/golang/mock/gomock"

	. "github.com/v2fly/v2ray-core/v5/app/router"
	"github.com/v2fly/v2ray-core/v5/app/router/routercommon"
	"github.com/v2fly/v2ray-core/v5/common"
	"github.com/v2fly/v2ray-core/v5/common/net"
	"github.com/v2fly/v2ray-core/v5/common/session"
	routing_session "github.com/v2fly/v2ray-core/v5/features/routing/session"
	"github.com/v2fly/v2ray-core/v5/testing/mocks"
)

func newTraceTestRouter(t *testing.T, config *Config) *Router {
	t.Helper()
	mockCtl := gomock.NewController(t)
	t.Cleanup(mockCtl.Finish)

	r := new(Router)
	err := r.Init(context.TODO(), config, mocks.NewDNSClient(mockCtl), &mockOutboundManager{
		Manager:         mocks.NewOutboundManager(mockCtl),
		HandlerSelector: mocks.NewOutboundHandlerSelector(mockCtl),
	}, nil)
	if err != nil {
		t.Fatalf("Router.Init failed: %v", err)
	}
	return r
}

func TestTraceRouteDomainExactIndex(t *testing.T) {
	r := newTraceTestRouter(t, &Config{
		Rule: []*RoutingRule{
			{
				TargetTag: &RoutingRule_Tag{Tag: "direct"},
				Domain: []*routercommon.Domain{
					{Type: routercommon.Domain_RootDomain, Value: "example.cn"},
				},
			},
			{
				TargetTag: &RoutingRule_Tag{Tag: "proxy"},
				Domain: []*routercommon.Domain{
					{Type: routercommon.Domain_RootDomain, Value: "openai.com"},
				},
			},
		},
	})

	domainCtx := routing_session.AsRoutingContext(session.ContextWithOutbound(context.Background(), &session.Outbound{
		Target: net.TCPDestination(net.DomainAddress("api.openai.com"), 443),
	}))
	idx, tag, onIPPass, err := r.TraceRoute(domainCtx, nil)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if idx != 1 || tag != "proxy" || onIPPass {
		t.Fatalf("got idx=%d tag=%q onIPPass=%v, want idx=1 tag=proxy onIPPass=false", idx, tag, onIPPass)
	}
}

func TestTraceRouteIPIfNonMatchSecondPass(t *testing.T) {
	r := newTraceTestRouter(t, &Config{
		DomainStrategy: DomainStrategy_IpIfNonMatch,
		Rule: []*RoutingRule{
			{
				TargetTag: &RoutingRule_Tag{Tag: "block"},
				Domain: []*routercommon.Domain{
					{Type: routercommon.Domain_Full, Value: "blocked.example"},
				},
			},
			{
				TargetTag: &RoutingRule_Tag{Tag: "cn-direct"},
				Cidr: []*routercommon.CIDR{
					{Ip: []byte{203, 0, 113, 0}, Prefix: 24},
				},
			},
		},
	})

	domainOnlyCtx := routing_session.AsRoutingContext(session.ContextWithOutbound(context.Background(), &session.Outbound{
		Target: net.TCPDestination(net.DomainAddress("app.example"), 443),
	}))
	withIPsCtx := routing_session.AsRoutingContext(session.ContextWithOutbound(context.Background(), &session.Outbound{
		Target: net.TCPDestination(net.IPAddress([]byte{203, 0, 113, 42}), 443),
	}))

	idx, tag, onIPPass, err := r.TraceRoute(domainOnlyCtx, withIPsCtx)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if idx != 1 || tag != "cn-direct" || !onIPPass {
		t.Fatalf("got idx=%d tag=%q onIPPass=%v, want idx=1 tag=cn-direct onIPPass=true", idx, tag, onIPPass)
	}
}

func TestTraceRouteIPOnDemandUsesWithIPsOnFirstPass(t *testing.T) {
	r := newTraceTestRouter(t, &Config{
		DomainStrategy: DomainStrategy_IpOnDemand,
		Rule: []*RoutingRule{
			{
				TargetTag: &RoutingRule_Tag{Tag: "ip-rule"},
				Cidr: []*routercommon.CIDR{
					{Ip: []byte{198, 51, 100, 0}, Prefix: 24},
				},
			},
		},
	})

	domainOnlyCtx := routing_session.AsRoutingContext(session.ContextWithOutbound(context.Background(), &session.Outbound{
		Target: net.TCPDestination(net.DomainAddress("svc.example"), 443),
	}))
	withIPsCtx := routing_session.AsRoutingContext(session.ContextWithOutbound(context.Background(), &session.Outbound{
		Target: net.TCPDestination(net.IPAddress([]byte{198, 51, 100, 9}), 443),
	}))

	idx, tag, onIPPass, err := r.TraceRoute(domainOnlyCtx, withIPsCtx)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if idx != 0 || tag != "ip-rule" || onIPPass {
		t.Fatalf("got idx=%d tag=%q onIPPass=%v, want idx=0 tag=ip-rule onIPPass=false", idx, tag, onIPPass)
	}
}

func TestTraceRouteUnmatchedReturnsErrNoClue(t *testing.T) {
	r := newTraceTestRouter(t, &Config{
		Rule: []*RoutingRule{
			{
				TargetTag: &RoutingRule_Tag{Tag: "proxy"},
				Domain: []*routercommon.Domain{
					{Type: routercommon.Domain_Full, Value: "only.example"},
				},
			},
		},
	})

	domainCtx := routing_session.AsRoutingContext(session.ContextWithOutbound(context.Background(), &session.Outbound{
		Target: net.TCPDestination(net.DomainAddress("other.example"), 443),
	}))
	idx, tag, onIPPass, err := r.TraceRoute(domainCtx, nil)
	if !errors.Is(err, common.ErrNoClue) {
		t.Fatalf("got err=%v, want common.ErrNoClue", err)
	}
	if idx != -1 || tag != "" || onIPPass {
		t.Fatalf("got idx=%d tag=%q onIPPass=%v, want -1 / empty / false", idx, tag, onIPPass)
	}
}
