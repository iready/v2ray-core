package dns

import (
	"net"
	"sync"
	"testing"
)

func TestNotifyARecordBypassCallsChinaHook(t *testing.T) {
	var got []net.IP
	SetChinaBypassIPHook(func(ips []net.IP) {
		got = append(got, ips...)
	})
	SetExtraBypassAHook(nil)
	t.Cleanup(func() {
		SetChinaBypassIPHook(nil)
		SetExtraBypassAHook(nil)
	})

	NotifyARecordBypass("www.baidu.com", []net.IP{net.ParseIP("1.2.3.4")})
	if len(got) != 1 || got[0].String() != "1.2.3.4" {
		t.Fatalf("ChinaBypassIPHook got %v", got)
	}
}

func TestNotifyARecordBypassConcurrentHookUpdates(t *testing.T) {
	t.Cleanup(func() {
		SetChinaBypassIPHook(nil)
		SetExtraBypassAHook(nil)
	})

	ip := []net.IP{net.ParseIP("1.2.3.4")}
	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 200; j++ {
				if j%2 == 0 {
					SetChinaBypassIPHook(func([]net.IP) {})
					SetExtraBypassAHook(func(string, []net.IP) {})
				} else {
					SetChinaBypassIPHook(nil)
					SetExtraBypassAHook(nil)
				}
			}
		}()
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 200; j++ {
				NotifyARecordBypass("www.baidu.com", ip)
			}
		}()
	}
	wg.Wait()
}
