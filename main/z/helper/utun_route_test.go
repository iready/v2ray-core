//go:build darwin

package helper

import (
	"errors"
	"net/netip"
	"strings"
	"testing"

	"golang.org/x/net/route"
	"golang.org/x/sys/unix"
)

func TestRouteArgsWithSrc(t *testing.T) {
	got := routeArgsWithSrc([]string{"-n", "change", "-host", "1.2.3.4", "10.0.0.1"}, "10.0.0.8")
	want := "-n change -ifa 10.0.0.8 -host 1.2.3.4 10.0.0.1"
	if strings.Join(got, " ") != want {
		t.Fatalf("got %q", strings.Join(got, " "))
	}
	plain := routeArgsWithSrc([]string{"-n", "add", "-host", "1.2.3.4", "10.0.0.1"}, "")
	if strings.Join(plain, " ") != "-n add -host 1.2.3.4 10.0.0.1" {
		t.Fatalf("empty src got %q", strings.Join(plain, " "))
	}
}

func TestRouteNotInTable(t *testing.T) {
	if !routeNotInTable("change host 1.2.3.4: not in table") {
		t.Fatal("missing route")
	}
	if routeNotInTable("File exists") {
		t.Fatal("exists is not missing")
	}
}

func TestIsRouteIPv4(t *testing.T) {
	if !isRouteIPv4("1.2.3.4") {
		t.Fatal("ipv4")
	}
	if isRouteIPv4("apple.com") || isRouteIPv4("") || isRouteIPv4("link#23") {
		t.Fatal("name is not a route address")
	}
}

func ribMsg(flags, index int, dst, mask, gw, ifa route.Addr) route.Message {
	addrs := make([]route.Addr, unix.RTAX_MAX)
	addrs[unix.RTAX_DST] = dst
	addrs[unix.RTAX_GATEWAY] = gw
	addrs[unix.RTAX_NETMASK] = mask
	addrs[unix.RTAX_IFA] = ifa
	return &route.RouteMessage{Flags: flags, Index: index, Addrs: addrs}
}

func v4(a, b, c, d byte) *route.Inet4Addr { return &route.Inet4Addr{IP: [4]byte{a, b, c, d}} }

func TestParseDarwinRoutes(t *testing.T) {
	names := map[int]string{15: "en0", 26: "utun5", 30: "utun6"}
	msgs := []route.Message{
		// 0/2 → utun5（link 网关）
		ribMsg(unix.RTF_UP|unix.RTF_STATIC, 26, v4(0, 0, 0, 0), v4(192, 0, 0, 0), &route.LinkAddr{Index: 26}, v4(100, 127, 0, 1)),
		// 外部 VPN 接管的全局 default
		ribMsg(unix.RTF_UP|unix.RTF_GATEWAY|unix.RTF_STATIC, 30, v4(0, 0, 0, 0), v4(0, 0, 0, 0), v4(10, 8, 0, 1), v4(10, 8, 0, 2)),
		// 物理网卡上的 scoped default
		ribMsg(unix.RTF_UP|unix.RTF_GATEWAY|unix.RTF_STATIC|unix.RTF_IFSCOPE, 15, v4(0, 0, 0, 0), v4(0, 0, 0, 0), v4(192, 168, 1, 1), v4(192, 168, 1, 8)),
		// 绕行 host 路由
		ribMsg(unix.RTF_UP|unix.RTF_GATEWAY|unix.RTF_HOST|unix.RTF_STATIC, 15, v4(43, 242, 200, 48), nil, v4(192, 168, 1, 1), v4(192, 168, 1, 8)),
		// 已失效条目
		ribMsg(unix.RTF_GATEWAY, 15, v4(1, 1, 1, 1), nil, v4(192, 168, 1, 1), nil),
	}
	routes := parseDarwinRoutes(msgs, names)
	if len(routes) != 4 {
		t.Fatalf("got %d routes: %+v", len(routes), routes)
	}
	tun, ok := darwinRouteFor(routes, netip.MustParsePrefix("0.0.0.0/2"))
	if !ok || tun.Iface != "utun5" || tun.Gateway.IsValid() {
		t.Fatalf("0/2 got %+v ok=%v", tun, ok)
	}
	if !darwinRouteCurrent(routes, "43.242.200.48", "192.168.1.1", "192.168.1.8") {
		t.Fatal("bypass host with same gateway and src must be current")
	}
	if darwinRouteCurrent(routes, "43.242.200.48", "192.168.1.1", "10.0.0.9") {
		t.Fatal("stale src must be rewritten")
	}
	if darwinRouteCurrent(routes, "43.242.200.48", "10.0.0.1", "") {
		t.Fatal("other gateway must be rewritten")
	}
	gw, iface, ok := darwinDefaultPhysical(routes, isDarwinVirtualIface)
	if !ok || gw.String() != "192.168.1.1" || iface != "en0" {
		t.Fatalf("default got gw=%v iface=%q ok=%v, want scoped en0 fallback", gw, iface, ok)
	}
}

func TestDeadDarwinHostRoutes(t *testing.T) {
	cur, old := netip.MustParseAddr("192.168.1.7"), netip.MustParseAddr("10.198.164.85")
	host := func(dst string, ifa netip.Addr, mod func(*darwinRoute)) darwinRoute {
		r := darwinRoute{Dst: netip.MustParsePrefix(dst + "/32"), Gateway: netip.MustParseAddr("10.0.0.1"), Ifa: ifa, Iface: "en0", Static: true}
		if mod != nil {
			mod(&r)
		}
		return r
	}
	routes := []darwinRoute{
		host("1.1.1.1", cur, nil),
		host("2.2.2.2", old, nil),
		host("3.3.3.3", old, func(r *darwinRoute) { r.Scoped = true }),
		host("4.4.4.4", old, func(r *darwinRoute) { r.Static = false }),
		host("5.5.5.5", old, func(r *darwinRoute) { r.Gateway = netip.Addr{} }),
		{Dst: netip.MustParsePrefix("6.6.0.0/16"), Gateway: netip.MustParseAddr("10.0.0.1"), Ifa: old, Static: true},
	}
	got := deadDarwinHostRoutes(routes, map[netip.Addr]bool{cur: true})
	if strings.Join(got, ",") != "2.2.2.2" {
		t.Fatalf("got %v, want only 2.2.2.2", got)
	}
}

func TestPlanDarwinTUNRoute(t *testing.T) {
	dst := netip.MustParsePrefix("64.0.0.0/2")
	at := func(iface string) []darwinRoute {
		return []darwinRoute{{Dst: dst, Iface: iface}, {Dst: dst, Iface: "en0", Scoped: true}}
	}
	cases := []struct {
		name   string
		routes []darwinRoute
		want   tunRouteAction
	}{
		{"missing", nil, tunRouteAdd},
		{"owned", at("utun5"), tunRouteKeep},
		{"hijacked to physical", at("en0"), tunRouteRepair},
		{"external vpn", at("utun9"), tunRouteForeign},
	}
	for _, c := range cases {
		if got := planDarwinTUNRoute(c.routes, dst, "utun5"); got != c.want {
			t.Errorf("%s: got %v want %v", c.name, got, c.want)
		}
	}
}

func TestUpsertDarwinRouteWithRunner(t *testing.T) {
	delArgs := []string{"-n", "delete", "-host", "1.2.3.4"}
	addArgs := []string{"-n", "add", "-ifa", "10.0.0.8", "-host", "1.2.3.4", "10.0.0.1"}

	t.Run("first add succeeds", func(t *testing.T) {
		var calls []string
		err := upsertDarwinRouteWithRunner(delArgs, addArgs, func(args []string) ([]byte, error) {
			calls = append(calls, strings.Join(args, " "))
			return nil, nil
		})
		if err != nil {
			t.Fatalf("unexpected err: %v", err)
		}
		if len(calls) != 1 || calls[0] != strings.Join(addArgs, " ") {
			t.Fatalf("unexpected calls: %v", calls)
		}
	})

	t.Run("file exists deletes then re-adds", func(t *testing.T) {
		var calls []string
		err := upsertDarwinRouteWithRunner(delArgs, addArgs, func(args []string) ([]byte, error) {
			calls = append(calls, strings.Join(args, " "))
			if len(calls) == 1 {
				return []byte("route: writing to routing socket: File exists\n"), errors.New("exit status 1")
			}
			return nil, nil
		})
		if err != nil {
			t.Fatalf("unexpected err: %v", err)
		}
		if len(calls) != 3 {
			t.Fatalf("expected 3 calls, got %d: %v", len(calls), calls)
		}
		if calls[0] != strings.Join(addArgs, " ") || calls[1] != strings.Join(delArgs, " ") || calls[2] != strings.Join(addArgs, " ") {
			t.Fatalf("unexpected call order: %v", calls)
		}
	})

	t.Run("file exists with exit 0 still deletes then re-adds", func(t *testing.T) {
		var calls []string
		err := upsertDarwinRouteWithRunner(delArgs, addArgs, func(args []string) ([]byte, error) {
			calls = append(calls, strings.Join(args, " "))
			if len(calls) == 1 {
				return []byte("route: writing to routing socket: File exists\nadd host 1.2.3.4: gateway 10.0.0.1: File exists\n"), nil
			}
			return []byte("add host 1.2.3.4: gateway 10.0.0.1\n"), nil
		})
		if err != nil {
			t.Fatalf("unexpected err: %v", err)
		}
		if len(calls) != 3 || calls[1] != strings.Join(delArgs, " ") {
			t.Fatalf("expected add, delete, add; got %v", calls)
		}
	})

	t.Run("non-exists error returns immediately without delete", func(t *testing.T) {
		var calls []string
		err := upsertDarwinRouteWithRunner(delArgs, addArgs, func(args []string) ([]byte, error) {
			calls = append(calls, strings.Join(args, " "))
			return []byte("route: writing to routing socket: Network is unreachable\n"), errors.New("exit status 1")
		})
		if err == nil {
			t.Fatal("expected error")
		}
		if len(calls) != 1 {
			t.Fatalf("expected 1 call without delete, got %d: %v", len(calls), calls)
		}
	})
}
