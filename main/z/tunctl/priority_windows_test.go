//go:build windows

package tunctl

import (
	"testing"

	"golang.org/x/sys/windows"
)

func TestApplyProcessPriorityAndSwitchLevels(t *testing.T) {
	proc := windows.CurrentProcess()
	orig, err := windows.GetPriorityClass(proc)
	if err != nil {
		t.Fatalf("GetPriorityClass: %v", err)
	}
	t.Cleanup(func() {
		_ = windows.SetPriorityClass(proc, orig)
	})

	for _, tc := range []struct {
		want string
		cls  []string
	}{
		{"normal", []string{"Normal"}},
		{"above_normal", []string{"AboveNormal"}},
		{"high", []string{"High", "AboveNormal"}},
	} {
		_, cur, eco, err := ApplyProcessPriority(tc.want)
		if err != nil {
			t.Fatalf("ApplyProcessPriority(%q): %v", tc.want, err)
		}
		if !eco {
			t.Fatalf("expected ecoqos disabled for %q", tc.want)
		}
		matched := false
		for _, allowed := range tc.cls {
			if cur == allowed {
				matched = true
				break
			}
		}
		if !matched {
			t.Fatalf("ApplyProcessPriority(%q) current=%q want one of %v", tc.want, cur, tc.cls)
		}
	}

	if _, ok := NormalizeProcessPriority("realtime"); ok {
		t.Fatal("realtime must be rejected")
	}
}
