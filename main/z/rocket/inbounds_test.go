package rocket

import "testing"

func TestParseInbounds(t *testing.T) {
	raw := `{
		"inbounds": [
			{"tag":"socks-in","protocol":"socks","listen":"127.0.0.1","port":1080},
			{"tag":"dns-in","protocol":"dokodemo-door","listen":"127.0.0.1","port":53,"settings":{"network":"tcp,udp","port":53}},
			{"tag":"range-in","protocol":"vmess","port":"10000-10010","streamSettings":{"network":"ws","security":"tls"}},
			{"listen":"0.0.0.0"}
		],
		"services": {"tun": {"tag":"tun-in","name":"tun0"}}
	}`
	got := ParseInbounds("alpha", raw)
	if len(got) != 4 {
		t.Fatalf("len=%d want 4: %+v", len(got), got)
	}
	if got[0].Tag != "socks-in" || got[0].Protocol != "socks" || got[0].Listen != "127.0.0.1" || got[0].Port != "1080" || got[0].ServerKey != "alpha" {
		t.Fatalf("socks: %+v", got[0])
	}
	if got[1].Protocol != "dokodemo-door" || got[1].Port != "53" || got[1].Network != "tcp,udp" {
		t.Fatalf("dns: %+v", got[1])
	}
	if got[2].Port != "10000-10010" || got[2].Network != "ws" || got[2].Security != "tls" {
		t.Fatalf("range: %+v", got[2])
	}
	if got[3].Protocol != "tun" || got[3].Tag != "tun-in" || got[3].Listen != "tun0" {
		t.Fatalf("tun: %+v", got[3])
	}
}
