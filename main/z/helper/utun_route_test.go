//go:build darwin

package helper

import (
	"errors"
	"strings"
	"testing"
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

func TestParseDarwinPhysicalDefaultFromNetstat(t *testing.T) {
	sample := `Routing tables

Internet:
Destination        Gateway            Flags               Netif Expire
0/1                link#24            UScg                utun5
default            link#24            UGScg               utun5
default            10.8.0.1           UGScg               utun5
default            192.168.1.1        UGScIg              en0
10                 192.168.1.1        UGSc                en0
`
	gw, iface := parseDarwinPhysicalDefaultFromNetstat(sample)
	if gw != "192.168.1.1" || iface != "en0" {
		t.Fatalf("got gw=%q iface=%q, want 192.168.1.1 en0", gw, iface)
	}
}

func TestParseDarwinRouteGetInterface(t *testing.T) {
	sample := `   route to: default
destination: default
       mask: 128.0.0.0
  interface: utun4
      flags: <UP,DONE,STATIC,PRCLONING,GLOBAL>
`
	if got := parseDarwinRouteGetInterface(sample); got != "utun4" {
		t.Fatalf("got %q want utun4", got)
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
