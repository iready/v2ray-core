//go:build windows

package tunctl

import (
	"log"
	"net"
	"sync"
	"time"

	"github.com/v2fly/v2ray-core/v5/app/tun/singtun"
	"golang.org/x/sys/windows"
)

const (
	winGatewayReconcileDelay = time.Second
	winGatewayPollEvery      = 3 * time.Second
)

var (
	gwWatchMu    sync.Mutex
	gwWatchUnreg func()
	gwWatchTimer *time.Timer
	gwWatchStop  chan struct{}
	gwWatchGen   uint64
)

func startGatewayWatch() {
	stopGatewayWatch()
	unreg, err := singtun.RegisterNetworkUpdate(scheduleWindowsGatewayReconcile)
	if err != nil {
		log.Printf("gateway watch: %v", err)
	}
	stop := make(chan struct{})
	gwWatchMu.Lock()
	gwWatchUnreg = unreg
	gwWatchStop = stop
	gen := gwWatchGen
	gwWatchMu.Unlock()
	go pollWindowsDefaultIface(gen, stop)
}

func stopGatewayWatch() {
	gwWatchMu.Lock()
	unreg := gwWatchUnreg
	gwWatchUnreg = nil
	stop := gwWatchStop
	gwWatchStop = nil
	gwWatchGen++
	if gwWatchTimer != nil {
		gwWatchTimer.Stop()
		gwWatchTimer = nil
	}
	gwWatchMu.Unlock()
	if stop != nil {
		close(stop)
	}
	if unreg != nil {
		unreg()
	}
}

func scheduleWindowsGatewayReconcile() {
	gwWatchMu.Lock()
	defer gwWatchMu.Unlock()
	if gwWatchStop == nil {
		return
	}
	if gwWatchTimer != nil {
		gwWatchTimer.Reset(winGatewayReconcileDelay)
		return
	}
	gen := gwWatchGen
	gwWatchTimer = time.AfterFunc(winGatewayReconcileDelay, func() {
		gwWatchMu.Lock()
		if gen != gwWatchGen {
			gwWatchMu.Unlock()
			return
		}
		gwWatchTimer = nil
		gwWatchMu.Unlock()
		reconcileWindowsDefaultIface()
	})
}

func pollWindowsDefaultIface(gen uint64, stop <-chan struct{}) {
	ticker := time.NewTicker(winGatewayPollEvery)
	defer ticker.Stop()
	for {
		select {
		case <-stop:
			return
		case <-ticker.C:
			gwWatchMu.Lock()
			active := gen == gwWatchGen
			gwWatchMu.Unlock()
			if !active {
				return
			}
			reconcileWindowsDefaultIface()
		}
	}
}

// probeWindowsDefaultRouteIface 只认 GetBestInterfaceEx 返回的物理默认出口，
// 不回落到候选列表首项，避免把已断开但仍 FlagUp 的网卡误判成已恢复。
func probeWindowsDefaultRouteIface() (name string, noRoute bool) {
	var idx uint32
	sa := &windows.SockaddrInet4{Addr: [4]byte{8, 8, 8, 8}}
	if err := windows.GetBestInterfaceEx(sa, &idx); err != nil {
		return "", true
	}
	iface, err := net.InterfaceByIndex(int(idx))
	if err != nil {
		return "", false
	}
	if !ifaceIsBindCandidate(*iface) {
		return "", false
	}
	return iface.Name, false
}

func reconcileWindowsDefaultIface() {
	if !BindInterfaceAuto() {
		return
	}
	name, noRoute := probeWindowsDefaultRouteIface()
	if noRoute {
		if getDialBindIface() != "" || !InspectHijackState().IfaceGone {
			onDialBindIfaceUpdate("")
		}
		return
	}
	if name == "" {
		return
	}
	diag := InspectHijackState()
	cur := getDialBindIface()
	if diag.IfaceGone || cur != name {
		if diag.IfaceGone {
			log.Printf("gateway watch: 探测到默认网卡 %s，触发恢复", name)
		}
		onDialBindIfaceUpdate(name)
	}
}
