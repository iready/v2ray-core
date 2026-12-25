package outbound_test

import (
	"context"
	gonet "net"
	"testing"
	_ "unsafe"

	"google.golang.org/protobuf/types/known/anypb"

	core "github.com/v2fly/v2ray-core/v5"
	"github.com/v2fly/v2ray-core/v5/app/policy"
	. "github.com/v2fly/v2ray-core/v5/app/proxyman/outbound"
	"github.com/v2fly/v2ray-core/v5/app/stats"
	"github.com/v2fly/v2ray-core/v5/common/environment"
	"github.com/v2fly/v2ray-core/v5/common/environment/deferredpersistentstorage"
	"github.com/v2fly/v2ray-core/v5/common/environment/envctx"
	"github.com/v2fly/v2ray-core/v5/common/environment/filesystemimpl"
	"github.com/v2fly/v2ray-core/v5/common/environment/systemnetworkimpl"
	"github.com/v2fly/v2ray-core/v5/common/environment/transientstorageimpl"
	"github.com/v2fly/v2ray-core/v5/common/net"
	"github.com/v2fly/v2ray-core/v5/common/serial"
	"github.com/v2fly/v2ray-core/v5/features/outbound"
	"github.com/v2fly/v2ray-core/v5/proxy/freedom"
	"github.com/v2fly/v2ray-core/v5/transport/internet"
	_ "github.com/v2fly/v2ray-core/v5/transport/internet/tcp"
)

func TestInterfaces(t *testing.T) {
	_ = (outbound.Handler)(new(Handler))
	_ = (outbound.Manager)(new(Manager))
}

//go:linkname toContext github.com/v2fly/v2ray-core/v5.toContext
func toContext(ctx context.Context, v *core.Instance) context.Context

func startLoopbackListener(t *testing.T) net.Port {
	t.Helper()
	ln, err := gonet.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen loopback failed: %v", err)
	}
	t.Cleanup(func() {
		_ = ln.Close()
	})
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			_ = c.Close()
		}
	}()
	return net.Port(ln.Addr().(*gonet.TCPAddr).Port)
}

func TestOutboundWithoutStatCounter(t *testing.T) {
	port := startLoopbackListener(t)
	config := &core.Config{
		App: []*anypb.Any{
			serial.ToTypedMessage(&stats.Config{}),
			serial.ToTypedMessage(&policy.Config{
				System: &policy.SystemPolicy{
					Stats: &policy.SystemPolicy_Stats{
						InboundUplink: true,
					},
				},
			}),
		},
	}

	v, _ := core.New(config)
	v.AddFeature((outbound.Manager)(new(Manager)))
	ctx := toContext(context.Background(), v)
	defaultNetworkImpl := systemnetworkimpl.NewSystemNetworkDefault()
	defaultFilesystemImpl := filesystemimpl.NewDefaultFileSystemDefaultImpl()
	deferredPersistentStorageImpl := deferredpersistentstorage.NewDeferredPersistentStorage(ctx)
	rootEnv := environment.NewRootEnvImpl(ctx,
		transientstorageimpl.NewScopedTransientStorageImpl(), defaultNetworkImpl.Dialer(), defaultNetworkImpl.Listener(),
		defaultFilesystemImpl, deferredPersistentStorageImpl)
	proxyEnvironment := rootEnv.ProxyEnvironment("o")
	ctx = envctx.ContextWithEnvironment(ctx, proxyEnvironment)
	h, _ := NewHandler(ctx, &core.OutboundHandlerConfig{
		Tag:           "tag",
		ProxySettings: serial.ToTypedMessage(&freedom.Config{}),
	})
	handler := h.(*Handler)
	conn, err := handler.Dial(ctx, net.TCPDestination(net.LocalHostIP, port))
	if err != nil {
		t.Fatalf("Dial failed: %v", err)
	}
	statConn, ok := conn.(*internet.StatCouterConnection)
	if !ok {
		_ = conn.Close()
		t.Fatalf("Expected conn to be StatCouterConnection, got %T", conn)
	}
	if statConn.ReadCounter != nil || statConn.WriteCounter != nil {
		_ = conn.Close()
		t.Errorf("Expected nil stat counters, got read=%v write=%v", statConn.ReadCounter, statConn.WriteCounter)
	}
	_ = conn.Close()
	if _, _, active := handler.TrafficStats(); active != 0 {
		t.Errorf("Expected activeConns=0 after Close, got %d", active)
	}
}

func TestOutboundWithStatCounter(t *testing.T) {
	port := startLoopbackListener(t)
	config := &core.Config{
		App: []*anypb.Any{
			serial.ToTypedMessage(&stats.Config{}),
			serial.ToTypedMessage(&policy.Config{
				System: &policy.SystemPolicy{
					Stats: &policy.SystemPolicy_Stats{
						OutboundUplink:   true,
						OutboundDownlink: true,
					},
				},
			}),
		},
	}

	v, _ := core.New(config)
	v.AddFeature((outbound.Manager)(new(Manager)))
	ctx := toContext(context.Background(), v)
	defaultNetworkImpl := systemnetworkimpl.NewSystemNetworkDefault()
	defaultFilesystemImpl := filesystemimpl.NewDefaultFileSystemDefaultImpl()
	deferredPersistentStorageImpl := deferredpersistentstorage.NewDeferredPersistentStorage(ctx)
	rootEnv := environment.NewRootEnvImpl(ctx,
		transientstorageimpl.NewScopedTransientStorageImpl(), defaultNetworkImpl.Dialer(), defaultNetworkImpl.Listener(),
		defaultFilesystemImpl, deferredPersistentStorageImpl)
	proxyEnvironment := rootEnv.ProxyEnvironment("o")
	ctx = envctx.ContextWithEnvironment(ctx, proxyEnvironment)
	h, _ := NewHandler(ctx, &core.OutboundHandlerConfig{
		Tag:           "tag",
		ProxySettings: serial.ToTypedMessage(&freedom.Config{}),
	})
	handler := h.(*Handler)
	conn, err := handler.Dial(ctx, net.TCPDestination(net.LocalHostIP, port))
	if err != nil {
		t.Fatalf("Dial failed: %v", err)
	}
	statConn, ok := conn.(*internet.StatCouterConnection)
	if !ok {
		_ = conn.Close()
		t.Fatalf("Expected conn to be StatCouterConnection, got %T", conn)
	}
	if statConn.ReadCounter == nil || statConn.WriteCounter == nil {
		_ = conn.Close()
		t.Errorf("Expected non-nil stat counters, got read=%v write=%v", statConn.ReadCounter, statConn.WriteCounter)
	}
	_ = conn.Close()
	if _, _, active := handler.TrafficStats(); active != 0 {
		t.Errorf("Expected activeConns=0 after Close, got %d", active)
	}
}
