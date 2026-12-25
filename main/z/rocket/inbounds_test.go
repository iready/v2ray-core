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
	if got[3].Protocol != "tun" || got[3].Tag != "tun-in" || got[3].Listen != "tun0" || got[3].Kind != "tun" {
		t.Fatalf("tun: %+v", got[3])
	}
}

func TestParseInboundsRoutingLoopbackAndReverse(t *testing.T) {
	raw := `{
		"inbounds": [
			{"tag":"tun-dns-in","protocol":"dokodemo-door","listen":"127.0.0.1","port":53,"settings":{"address":"8.8.8.8","port":53}},
			{"tag":"mysql_in","protocol":"dokodemo-door","listen":"127.0.0.1","port":3306,"settings":{"address":"10.0.0.5","port":3306,"network":"tcp"}},
			{"tag":"socket_in","protocol":"dokodemo-door","listen":"127.0.0.1","port":9000,"settings":{"address":"10.0.0.9","port":9000,"network":"tcp"}},
			{"tag":"http-in","protocol":"http","listen":"127.0.0.1","port":10809}
		],
		"outbounds": [
			{"tag":"to_socket_in","protocol":"loopback","settings":{"inboundTag":"socket_in"}},
			{"tag":"kj_out","protocol":"vless","settings":{"vnext":[{"address":"1.2.3.4","port":443}]}},
			{"tag":"rev_mysql","protocol":"freedom","settings":{"redirect":"127.0.0.1:3306"}},
			{"tag":"dns-out","protocol":"dns"},
			{"tag":"blackhole","protocol":"blackhole"}
		],
		"routing": {
			"rules": [
				{"type":"field","inboundTag":"mysql_in,ali_mysql_in","port":"53","outboundTag":"dns-out"},
				{"type":"field","inboundTag":"mysql_in,ali_mysql_in","outboundTag":"to_socket_in"},
				{"type":"field","inboundTag":["socket_in"],"outboundTag":"kj_out"},
				{"type":"field","inboundTag":["bridge-a"],"domain":["full:rev.internal"],"outboundTag":"kj_out"},
				{"type":"field","inboundTag":["bridge-a"],"port":"3306","outboundTag":"rev_mysql"}
			]
		},
		"reverse": {
			"bridges": [
				{"tag":"bridge-a","domain":"rev.internal"},
				{"tag":"bridge-b","domain":"empty.internal"}
			]
		}
	}`

	got := ParseInbounds("srv1", raw)
	byTag := make(map[string]InboundSnapshot, len(got))
	for _, it := range got {
		byTag[it.Tag] = it
	}
	if gotDNS := byTag["tun-dns-in"]; gotDNS.Kind != "internal" || gotDNS.RouteOutbound != "" {
		t.Fatalf("tun-dns-in: %+v", gotDNS)
	}
	if gotMy := byTag["mysql_in"]; gotMy.Kind != "mapping" || gotMy.Target != "10.0.0.5:3306" || gotMy.RouteOutbound != "kj_out" {
		t.Fatalf("mysql_in: %+v", gotMy)
	}
	if gotHTTP := byTag["http-in"]; gotHTTP.Kind != "proxy" {
		t.Fatalf("http-in: %+v", gotHTTP)
	}
	if revMy := byTag["rev_mysql"]; revMy.Kind != "reverse" || revMy.Protocol != "reverse" || revMy.Port != "3306" || revMy.Target != "127.0.0.1:3306" || revMy.RouteOutbound != "kj_out" {
		t.Fatalf("rev_mysql: %+v", revMy)
	}
	if revB := byTag["bridge-b"]; revB.Kind != "reverse" || revB.Listen != "empty.internal" {
		t.Fatalf("bridge-b: %+v", revB)
	}
}
