package configmerge

import (
	"encoding/json"
	"fmt"
	"testing"

	"github.com/v2fly/v2ray-core/v5/app/tun/singtun"
	"github.com/v2fly/v2ray-core/v5/main/z/rvstore"
)

func TestApplyTunProfileMigratesLegacyServerIPAndPreservesCustomOrLocalOverride(t *testing.T) {
	serverWithIP := func(octets string) string {
		return fmt.Sprintf(`{"services":{"tun":{"tag":"tun-in","ips":[{"ip":[%s],"prefix":30}]}}}`, octets)
	}
	extractIP := func(t *testing.T, merged string) (string, int) {
		t.Helper()
		var doc map[string]interface{}
		if err := json.Unmarshal([]byte(merged), &doc); err != nil {
			t.Fatal(err)
		}
		tun := doc["services"].(map[string]interface{})["tun"].(map[string]interface{})
		ips := tun["ips"].([]interface{})
		ip, prefix, ok := parseTunIPsEntry(ips[0])
		if !ok {
			t.Fatalf("invalid ips entry: %+v", ips[0])
		}
		return fmt.Sprintf("%d.%d.%d.%d", ip[0], ip[1], ip[2], ip[3]), prefix
	}

	// 1. 服务端历史 172.19.0.1 且本地未显式指定 ips -> 自动迁移到默认 CGNAT 段
	out, err := ApplyTunProfile(serverWithIP("172,19,0,1"), rvstore.TunProfile{Use: true})
	if err != nil {
		t.Fatal(err)
	}
	gotIP, gotPrefix := extractIP(t, out)
	if gotIP != singtun.DefaultTunIPv4 || gotPrefix != singtun.DefaultTunPrefix {
		t.Fatalf("legacy 172.19.0.1 got %s/%d want %s/%d", gotIP, gotPrefix, singtun.DefaultTunIPv4, singtun.DefaultTunPrefix)
	}

	// 2. 服务端自定义非冲突段 100.88.0.1 -> 原样保留
	out, err = ApplyTunProfile(serverWithIP("100,88,0,1"), rvstore.TunProfile{Use: true})
	if err != nil {
		t.Fatal(err)
	}
	gotIP, _ = extractIP(t, out)
	if gotIP != "100.88.0.1" {
		t.Fatalf("custom server ip got %s want 100.88.0.1", gotIP)
	}

	// 3. 本地显式指定 ips（即使指定非默认或旧段）-> 优先按本地配置
	for _, want := range [][]interface{}{
		{float64(10), float64(200), float64(0), float64(1)},
		{float64(172), float64(19), float64(0), float64(1)},
	} {
		out, err = ApplyTunProfile(serverWithIP("100,88,0,1"), rvstore.TunProfile{
			Use: true,
			Services: map[string]interface{}{
				"ips": []interface{}{
					map[string]interface{}{"ip": want, "prefix": float64(30)},
				},
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		gotIP, _ = extractIP(t, out)
		wantStr := fmt.Sprintf("%d.%d.%d.%d", int(want[0].(float64)), int(want[1].(float64)), int(want[2].(float64)), int(want[3].(float64)))
		if gotIP != wantStr {
			t.Fatalf("explicit local ips got %s want %s", gotIP, wantStr)
		}
	}
}
