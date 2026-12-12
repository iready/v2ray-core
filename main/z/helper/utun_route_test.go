//go:build darwin

package helper

import (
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
