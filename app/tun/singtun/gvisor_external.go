//go:build with_gvisor

package singtun

import (
	"context"
	"fmt"
	"net/netip"
	"time"

	"github.com/sagernet/gvisor/pkg/tcpip"
	"github.com/sagernet/gvisor/pkg/tcpip/stack"
	"github.com/sagernet/gvisor/pkg/tcpip/transport/icmp"
	"github.com/sagernet/gvisor/pkg/tcpip/transport/tcp"
	"github.com/sagernet/gvisor/pkg/tcpip/transport/udp"
	stun "github.com/sagernet/sing-tun"
)

type externalGVisorStack struct {
	ctx                  context.Context
	tun                  stun.GVisorTun
	inet4Address         netip.Addr
	inet6Address         netip.Addr
	inet4LoopbackAddress []netip.Addr
	inet6LoopbackAddress []netip.Addr
	udpTimeout           time.Duration
	icmpTimeout          time.Duration
	broadcastAddr        netip.Addr
	handler              stun.Handler
	stack                *stack.Stack
	endpoint             stack.LinkEndpoint
}

// newExternalGVisorStack creates a gVisor stack for external Android TUN file descriptors
// with isLocalStack=false and a 4 MiB TCP receive/send window (instead of sing-tun's 128 KiB cap).
func newExternalGVisorStack(options stun.StackOptions) (stun.Stack, error) {
	gTun, isGTun := options.Tun.(stun.GVisorTun)
	if !isGTun {
		return nil, fmt.Errorf("gVisor stack is unsupported on current platform")
	}

	var inet4Address, inet6Address netip.Addr
	if len(options.TunOptions.Inet4Address) > 0 {
		inet4Address = options.TunOptions.Inet4Address[0].Addr()
	}
	if len(options.TunOptions.Inet6Address) > 0 {
		inet6Address = options.TunOptions.Inet6Address[0].Addr()
	}

	return &externalGVisorStack{
		ctx:                  options.Context,
		tun:                  gTun,
		inet4Address:         inet4Address,
		inet6Address:         inet6Address,
		inet4LoopbackAddress: options.TunOptions.Inet4LoopbackAddress,
		inet6LoopbackAddress: options.TunOptions.Inet6LoopbackAddress,
		udpTimeout:           options.UDPTimeout,
		icmpTimeout:          options.ICMPTimeout,
		broadcastAddr:        stun.BroadcastAddr(options.TunOptions.Inet4Address),
		handler:              options.Handler,
	}, nil
}

func (t *externalGVisorStack) Start() error {
	linkEndpoint, nicOptions, err := t.tun.NewEndpoint()
	if err != nil {
		return err
	}
	linkEndpoint = &stun.LinkEndpointFilter{
		LinkEndpoint:     linkEndpoint,
		BroadcastAddress: t.broadcastAddr,
		Writer:           t.tun,
	}
	ipStack, err := stun.NewGVisorStackWithOptions(linkEndpoint, nicOptions, false)
	if err != nil {
		return err
	}
	if tcpErr := ipStack.SetTransportProtocolOption(tcp.ProtocolNumber, &tcpip.TCPReceiveBufferSizeRangeOption{
		Min:     tcp.MinBufferSize,
		Default: 256 << 10,
		Max:     4 << 20,
	}); tcpErr != nil {
		ipStack.Close()
		return fmt.Errorf("set gvisor tcp rx buffer: %s", tcpErr)
	}
	if tcpErr := ipStack.SetTransportProtocolOption(tcp.ProtocolNumber, &tcpip.TCPSendBufferSizeRangeOption{
		Min:     tcp.MinBufferSize,
		Default: 256 << 10,
		Max:     4 << 20,
	}); tcpErr != nil {
		ipStack.Close()
		return fmt.Errorf("set gvisor tcp tx buffer: %s", tcpErr)
	}

	ipStack.SetTransportProtocolHandler(tcp.ProtocolNumber, stun.NewTCPForwarderWithLoopback(t.ctx, ipStack, t.handler, t.inet4LoopbackAddress, t.inet6LoopbackAddress, t.tun).HandlePacket)
	ipStack.SetTransportProtocolHandler(udp.ProtocolNumber, stun.NewUDPForwarder(t.ctx, ipStack, t.handler, t.udpTimeout).HandlePacket)
	icmpForwarder := stun.NewICMPForwarder(t.ctx, ipStack, t.handler, t.icmpTimeout)
	icmpForwarder.SetLocalAddresses(t.inet4Address, t.inet6Address)
	ipStack.SetTransportProtocolHandler(icmp.ProtocolNumber4, icmpForwarder.HandlePacket)
	ipStack.SetTransportProtocolHandler(icmp.ProtocolNumber6, icmpForwarder.HandlePacket)
	t.stack = ipStack
	t.endpoint = linkEndpoint
	return nil
}

func (t *externalGVisorStack) Close() error {
	if t.stack == nil {
		return nil
	}
	t.endpoint.Attach(nil)
	t.stack.Close()
	for _, endpoint := range t.stack.CleanupEndpoints() {
		endpoint.Abort()
	}
	return nil
}
