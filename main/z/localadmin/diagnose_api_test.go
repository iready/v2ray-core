package localadmin

import "testing"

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
}
