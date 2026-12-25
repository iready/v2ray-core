package localadmin

import (
	"strings"
	"testing"

	"github.com/v2fly/v2ray-core/v5/main/z/rocket"
	"github.com/v2fly/v2ray-core/v5/main/z/rvstore"
	"github.com/v2fly/v2ray-core/v5/main/z/tunctl"
)

func TestSynthesizeVerdictForeignIPPolicyModes(t *testing.T) {
	t.Run("Mode A skips https_foreign_ip without proxy_ip_path false alarm", func(t *testing.T) {
		byID := map[string]DiagnoseCheck{
			"direct_dns":        {ID: "direct_dns", OK: true, Level: "ok"},
			"https_cn":          {ID: "https_cn", OK: true, Level: "ok"},
			"https_proxy":       {ID: "https_proxy", OK: true, Level: "ok"},
			"foreign_ip_policy": {ID: "foreign_ip_policy", OK: true, Level: "ok"},
		}
		_, cause, _ := synthesizeVerdict(true, byID)
		if cause != "browser_side" {
			t.Fatalf("cause=%q want browser_side", cause)
		}
	})

	t.Run("Mode A proxy failure yields proxy_dead rather than fakedns_or_domain", func(t *testing.T) {
		byID := map[string]DiagnoseCheck{
			"direct_dns":        {ID: "direct_dns", OK: true, Level: "ok"},
			"https_cn":          {ID: "https_cn", OK: true, Level: "ok"},
			"https_proxy":       {ID: "https_proxy", OK: false, Level: "fail"},
			"foreign_ip_policy": {ID: "foreign_ip_policy", OK: true, Level: "ok"},
		}
		_, cause, _ := synthesizeVerdict(true, byID)
		if cause != "proxy_dead" {
			t.Fatalf("cause=%q want proxy_dead", cause)
		}
	})

	t.Run("Bypass-CN foreign IP failure yields proxy_ip_path", func(t *testing.T) {
		byID := map[string]DiagnoseCheck{
			"direct_dns":       {ID: "direct_dns", OK: true, Level: "ok"},
			"https_cn":         {ID: "https_cn", OK: true, Level: "ok"},
			"https_proxy":      {ID: "https_proxy", OK: true, Level: "ok"},
			"https_foreign_ip": {ID: "https_foreign_ip", OK: false, Level: "fail"},
		}
		_, cause, _ := synthesizeVerdict(true, byID)
		if cause != "proxy_ip_path" {
			t.Fatalf("cause=%q want proxy_ip_path", cause)
		}
	})

	t.Run("TUN subnet conflict takes priority", func(t *testing.T) {
		byID := map[string]DiagnoseCheck{
			"tun_os_ifaces": {ID: "tun_os_ifaces", OK: false, Level: "fail", Detail: "网段冲突：Ethernet (172.19.203.10/24 与 TUN 172.19.0.0/16 重叠)"},
		}
		_, cause, _ := synthesizeVerdict(true, byID)
		if cause != "tun_subnet_conflict" {
			t.Fatalf("cause=%q want tun_subnet_conflict", cause)
		}
	})

	t.Run("Missing FakeDNS route takes priority", func(t *testing.T) {
		byID := map[string]DiagnoseCheck{
			"os_routes": {ID: "os_routes", OK: false, Level: "fail", Detail: "TUN 劫持中但路由表缺少 198.18.0.0/15 (FakeDNS) 路由"},
		}
		_, cause, _ := synthesizeVerdict(true, byID)
		if cause != "tun_fakedns_route_missing" {
			t.Fatalf("cause=%q want tun_fakedns_route_missing", cause)
		}
	})

	t.Run("OS resolver mismatch yields system_dns_not_hijacked", func(t *testing.T) {
		byID := map[string]DiagnoseCheck{
			"direct_dns":        {ID: "direct_dns", OK: true, Level: "ok"},
			"https_cn":          {ID: "https_cn", OK: true, Level: "ok"},
			"https_proxy":       {ID: "https_proxy", OK: true, Level: "ok"},
			"system_dns_hijack": {ID: "system_dns_hijack", OK: false, Level: "fail"},
		}
		_, cause, _ := synthesizeVerdict(true, byID)
		if cause != "system_dns_not_hijacked" {
			t.Fatalf("cause=%q want system_dns_not_hijacked", cause)
		}
	})

	t.Run("Active system proxy yields system_proxy_conflict when probes pass", func(t *testing.T) {
		byID := map[string]DiagnoseCheck{
			"direct_dns":  {ID: "direct_dns", OK: true, Level: "ok"},
			"https_cn":    {ID: "https_cn", OK: true, Level: "ok"},
			"https_proxy": {ID: "https_proxy", OK: true, Level: "ok"},
			"sys_proxy":   {ID: "sys_proxy", OK: true, Level: "warn"},
		}
		_, cause, _ := synthesizeVerdict(true, byID)
		if cause != "system_proxy_conflict" {
			t.Fatalf("cause=%q want system_proxy_conflict", cause)
		}
	})

	t.Run("Port 53 occupied yields dns_port53_occupied", func(t *testing.T) {
		byID := map[string]DiagnoseCheck{
			"dns_port53": {ID: "dns_port53", OK: false, Level: "fail", Detail: "UDP 127.0.0.1:53 被 pid=4004 (svchost.exe) 占用"},
		}
		_, cause, _ := synthesizeVerdict(true, byID)
		if cause != "dns_port53_occupied" {
			t.Fatalf("cause=%q want dns_port53_occupied", cause)
		}
	})
}

func TestCheckTunConfigAndOutbounds(t *testing.T) {
	ownerRaw := `{
		"services": {"tun": {"tag": "tun-in", "name": "tun0", "mtu": 1500, "ips": [{"ip": [100,127,0,1], "prefix": 30}]}},
		"routing": {"rules": [
			{"type": "field", "inboundTag": ["tun-in"], "domain": ["geosite:gfw"], "outboundTag": "proxy"},
			{"type": "field", "inboundTag": ["tun-in"], "outboundTag": "direct"}
		]}
	}`
	snap := StatusSnapshot{
		TunLocalUse: true,
		Outbounds: []rocket.OutboundSnapshot{
			{ServerKey: "hk", Tag: "proxy", Protocol: "trojan", Address: "1.2.3.4", Port: 443, Network: "tcp", Security: "tls", Remote: true},
		},
	}
	ch := checkTunConfigAndRules(snap, rvstore.TunProfile{Use: true}, ownerRaw)
	if !ch.OK || ch.Level != "ok" || len(ch.Details) < 3 {
		t.Fatalf("unexpected tun config check: %+v", ch)
	}
	if ob := checkOutboundsAndFaults(snap); !ob.OK || len(ob.Details) != 1 || !strings.Contains(ob.Details[0], "1.2.3.4:443") {
		t.Fatalf("unexpected outbounds check: %+v", ob)
	}
	if pr := checkSystemProxyConflict(tunctl.TunDiagSnapshot{}); !pr.OK || pr.Level != "ok" {
		t.Fatalf("unexpected sys_proxy check: %+v", pr)
	}
}

func TestCheckProcessPriority(t *testing.T) {
	warn := checkProcessPriority(tunctl.TunDiagSnapshot{ProcessPriority: "BelowNormal", ProcessPriorityLow: true})
	if !warn.OK || warn.Level != "warn" || !strings.Contains(warn.Detail, "BelowNormal") {
		t.Fatalf("unexpected warn priority check: %+v", warn)
	}
	ok := checkProcessPriority(tunctl.TunDiagSnapshot{ProcessPriority: "High", ProcessPriorityLow: false})
	if !ok.OK || ok.Level != "ok" || ok.Detail != "High" {
		t.Fatalf("unexpected ok priority check: %+v", ok)
	}
}
