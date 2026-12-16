//go:build windows

package tunctl

import (
	"errors"
	"strings"
	"testing"
)

func TestEnsureWindowsFakeDNSRouteDeletesStaleAndFallsBackToChange(t *testing.T) {
	orig := runFakeDNSRouteCmd
	t.Cleanup(func() { runFakeDNSRouteCmd = orig })

	var calls []string
	runFakeDNSRouteCmd = func(name string, args ...string) ([]byte, error) {
		calls = append(calls, name+" "+strings.Join(args, " "))
		return nil, nil
	}
	if err := ensureWindowsFakeDNSRoute(12, "100.127.0.1"); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(calls) != 2 ||
		!strings.HasPrefix(calls[0], "route delete 198.18.0.0 mask 255.254.0.0") ||
		calls[1] != "route add 198.18.0.0 mask 255.254.0.0 100.127.0.2 metric 1 if 12" {
		t.Fatalf("unexpected route calls: %v", calls)
	}

	calls = nil
	runFakeDNSRouteCmd = func(name string, args ...string) ([]byte, error) {
		calls = append(calls, name+" "+strings.Join(args, " "))
		if len(args) > 0 && args[0] == "add" {
			return []byte{0xb6, 0xd4, 0xcf, 0xf3, 0xd2, 0xd1, 0xb4, 0xe6, 0xd4, 0xda}, errors.New("exit status 1")
		}
		return nil, nil
	}
	if err := ensureWindowsFakeDNSRoute(15, "100.88.0.1"); err != nil {
		t.Fatalf("expected change fallback to succeed: %v", err)
	}
	if len(calls) != 3 ||
		calls[2] != "route change 198.18.0.0 mask 255.254.0.0 100.88.0.2 metric 1 if 15" {
		t.Fatalf("unexpected fallback calls: %v", calls)
	}
}
