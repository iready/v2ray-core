package singtun

import "testing"

func TestIsDirectOutboundTag(t *testing.T) {
	cases := []struct {
		tag  string
		want bool
	}{
		{"direct", true},
		{"DIRECT", true},
		{"freedom", true},
		{" Freedom ", true},
		{"proxy", false},
		{"", false},
		{"blackhole", false},
		{"dns-out", false},
	}
	for _, tc := range cases {
		if got := IsDirectOutboundTag(tc.tag); got != tc.want {
			t.Fatalf("IsDirectOutboundTag(%q)=%v want %v", tc.tag, got, tc.want)
		}
	}
}
