//go:build darwin

package tunctl

import (
	"errors"
	"net"
	"strings"
	"sync"

	"github.com/v2fly/v2ray-core/v5/app/tun/singtun"
	"golang.org/x/sys/unix"
)

var errNoBindInterface = errors.New("no outbound bind interface")

var (
	darwinIfIndexMu    sync.RWMutex
	darwinIfIndexCache map[string]int
)

func clearBindIfIndex() {
	darwinIfIndexMu.Lock()
	darwinIfIndexCache = nil
	darwinIfIndexMu.Unlock()
}

func lookupDarwinInterfaceIndex(name string) (int, error) {
	darwinIfIndexMu.RLock()
	if idx, ok := darwinIfIndexCache[name]; ok && idx > 0 {
		darwinIfIndexMu.RUnlock()
		return idx, nil
	}
	darwinIfIndexMu.RUnlock()

	iface, err := net.InterfaceByName(name)
	if err != nil {
		return 0, err
	}
	darwinIfIndexMu.Lock()
	if darwinIfIndexCache == nil {
		darwinIfIndexCache = make(map[string]int)
	}
	darwinIfIndexCache[name] = iface.Index
	darwinIfIndexMu.Unlock()
	return iface.Index, nil
}

func bindOutboundToInterface(network, address string, fd uintptr, device string) error {
	name := strings.TrimSpace(device)
	if name == "" {
		name = strings.TrimSpace(singtun.CurrentInterfaceName())
	}
	if name == "" {
		return errNoBindInterface
	}
	ensureDirectBypassRoute(network, address)

	level, opt := unix.IPPROTO_IP, unix.IP_BOUND_IF
	if strings.HasSuffix(network, "6") {
		level, opt = unix.IPPROTO_IPV6, unix.IPV6_BOUND_IF
	}
	idx, err := lookupDarwinInterfaceIndex(name)
	if err != nil {
		return err
	}
	err = unix.SetsockoptInt(int(fd), level, opt, idx)
	if errors.Is(err, unix.ENXIO) || errors.Is(err, unix.ENODEV) || errors.Is(err, unix.EINVAL) {
		clearBindIfIndex()
		if freshIdx, freshErr := lookupDarwinInterfaceIndex(name); freshErr == nil && freshIdx != idx {
			return unix.SetsockoptInt(int(fd), level, opt, freshIdx)
		}
	}
	return err
}
