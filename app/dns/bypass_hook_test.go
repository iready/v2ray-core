package dns

import (
	"net"
	"testing"
)

func TestNotifyARecordBypassCallsChinaHook(t *testing.T) {
	var got []net.IP
	ChinaBypassIPHook = func(ips []net.IP) {
		got = append(got, ips...)
	}
	ExtraBypassAHook = nil
	t.Cleanup(func() {
		ChinaBypassIPHook = nil
		ExtraBypassAHook = nil
	})

	NotifyARecordBypass("www.baidu.com", []net.IP{net.ParseIP("1.2.3.4")})
	if len(got) != 1 || got[0].String() != "1.2.3.4" {
		t.Fatalf("ChinaBypassIPHook got %v", got)
	}
}
