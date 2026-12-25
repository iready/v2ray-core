package outbound

import (
	"context"
	gonet "net"
	"sync/atomic"

	"github.com/v2fly/v2ray-core/v5/common/net"
)

// EgressTapPredicate 判断给定出站 tag 与目标地址是否需要进入透明抓包。
type EgressTapPredicate func(tag string, dest net.Destination) bool

// EgressTapFunc 对命中出站流量的透明劫持处理函数。
type EgressTapFunc func(
	ctx context.Context,
	tag string,
	dest net.Destination,
	clientConn gonet.Conn,
	dialUpstream func(ctx context.Context, target net.Destination) (gonet.Conn, error),
) error

type egressTapEntry struct {
	shouldTap EgressTapPredicate
	tap       EgressTapFunc
}

var globalEgressTap atomic.Pointer[egressTapEntry]

// SetEgressTap 注册出站透明抓包钩子（单向依赖，避免 outbound 包反引 mitmctl）。
func SetEgressTap(shouldTap EgressTapPredicate, tap EgressTapFunc) {
	if shouldTap == nil || tap == nil {
		globalEgressTap.Store(nil)
		return
	}
	globalEgressTap.Store(&egressTapEntry{
		shouldTap: shouldTap,
		tap:       tap,
	})
}

// ClearEgressTap 清空出站透明抓包钩子。
func ClearEgressTap() {
	globalEgressTap.Store(nil)
}

func getEgressTap() (EgressTapPredicate, EgressTapFunc) {
	entry := globalEgressTap.Load()
	if entry == nil {
		return nil, nil
	}
	return entry.shouldTap, entry.tap
}

type egressTapBypassKey struct{}

func withEgressTapBypass(ctx context.Context) context.Context {
	return context.WithValue(ctx, egressTapBypassKey{}, true)
}

func isEgressTapBypass(ctx context.Context) bool {
	if ctx == nil {
		return false
	}
	v, _ := ctx.Value(egressTapBypassKey{}).(bool)
	return v
}
