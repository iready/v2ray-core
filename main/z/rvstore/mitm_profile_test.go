package rvstore

import (
	"encoding/json"
	"slices"
	"testing"
)

func TestEffectiveIgnoreHostsMediaBypass(t *testing.T) {
	p := MitmProfile{
		IgnoreHosts: []string{"localhost"},
		MediaBypass: true,
	}
	got := p.EffectiveIgnoreHosts()
	if !slices.Contains(got, "localhost") || !slices.Contains(got, "qpic.cn") {
		t.Fatalf("got %#v", got)
	}
	p.MediaBypass = false
	got = p.EffectiveIgnoreHosts()
	if slices.Contains(got, "qpic.cn") {
		t.Fatalf("should not include media when off: %#v", got)
	}
	for _, sysHost := range []string{"apple.com", "icloud.com", "icloud.com.cn"} {
		if !slices.Contains(got, sysHost) {
			t.Fatalf("expected built-in bypass host %q even when MediaBypass=false, got %#v", sysHost, got)
		}
	}
}

func TestNormalizeAndCloneMitmProfile(t *testing.T) {
	raw := MitmProfile{
		Enabled:      true,
		OutboundTags: []string{"server183"},
		Hosts:        []string{"api.example.com"},
		SSLMode:      "INVALID",
		IncludeHosts: []string{"api.example.com"},
		RewriteRules: []MitmRewriteRule{{
			ID:            "r1",
			Enabled:       true,
			Action:        "mock",
			DelayMs:       99999,
			SetHeaders:    map[string]string{"X-Test": "1"},
			RemoveHeaders: []string{"X-Old"},
		}},
		Report: MitmReportConfig{
			Enabled:   true,
			Endpoint:  "http://127.0.0.1:19600/report",
			Secret:    "s3cr3t",
			HasSecret: true,
			Hosts:     []string{"api.example.com"},
		},
	}
	norm := normalizeMitmProfile(raw)
	if norm.SSLMode != "exclude" {
		t.Fatalf("expected default exclude, got %q", norm.SSLMode)
	}
	if norm.RewriteRules[0].DelayMs != 30000 {
		t.Fatalf("expected delay clamped to 30000, got %d", norm.RewriteRules[0].DelayMs)
	}
	if norm.Report.HasSecret {
		t.Fatalf("HasSecret must not be persisted after normalize")
	}

	cloned := norm.Clone()
	cloned.IncludeHosts[0] = "other.com"
	cloned.RewriteRules[0].SetHeaders["X-Test"] = "2"
	cloned.RewriteRules[0].RemoveHeaders[0] = "X-New"
	cloned.Report.Hosts[0] = "changed.com"
	cloned.OutboundTags[0] = "other_tag"
	cloned.Hosts[0] = "other.host"

	if norm.IncludeHosts[0] != "api.example.com" {
		t.Fatalf("IncludeHosts mutated in source")
	}
	if norm.RewriteRules[0].SetHeaders["X-Test"] != "1" || norm.RewriteRules[0].RemoveHeaders[0] != "X-Old" {
		t.Fatalf("RewriteRules mutated in source")
	}
	if norm.Report.Hosts[0] != "api.example.com" {
		t.Fatalf("Report.Hosts mutated in source")
	}
	if norm.OutboundTags[0] != "server183" || norm.Hosts[0] != "api.example.com" {
		t.Fatalf("OutboundTags/Hosts mutated in source")
	}

	b, err := json.Marshal(norm)
	if err != nil {
		t.Fatalf("marshal error: %v", err)
	}
	var roundTrip MitmProfile
	if err := json.Unmarshal(b, &roundTrip); err != nil {
		t.Fatalf("unmarshal error: %v", err)
	}
	if roundTrip.Report.Endpoint != norm.Report.Endpoint || len(roundTrip.RewriteRules) != 1 {
		t.Fatalf("unexpected roundTrip: %+v", roundTrip)
	}
}
