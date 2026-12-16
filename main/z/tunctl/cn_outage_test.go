package tunctl

import (
	"reflect"
	"testing"
)

func TestDomesticOutageByCounts(t *testing.T) {
	cases := []struct {
		ok, n int
		want  bool
	}{
		{3, 3, false},
		{2, 3, false},
		{1, 3, true},
		{0, 3, true},
		{1, 2, false},
		{0, 2, true},
	}
	for _, tc := range cases {
		if got := domesticOutageByCounts(tc.ok, tc.n); got != tc.want {
			t.Fatalf("ok=%d n=%d: got %v want %v", tc.ok, tc.n, got, tc.want)
		}
	}
}

func TestSetPhysicalDNS(t *testing.T) {
	t.Cleanup(func() { SetPhysicalDNS(nil) })

	SetPhysicalDNS([]string{"119.29.29.29", "dns.alidns.com", "114.114.114.114:5353", "119.29.29.29"})
	got := physicalDNSServers()
	want := []string{"119.29.29.29:53", "114.114.114.114:5353"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("physicalDNSServers() = %v, want %v", got, want)
	}

	SetPhysicalDNS([]string{"dns.alidns.com"})
	fallback := physicalDNSServers()
	if len(fallback) == 0 {
		t.Fatal("expected fallback to default CN resolvers when no valid IP server is set")
	}
}
