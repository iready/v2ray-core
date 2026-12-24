package mitmctl

import (
	"testing"

	v2net "github.com/v2fly/v2ray-core/v5/common/net"
	"github.com/v2fly/v2ray-core/v5/main/z/rvstore"
	"github.com/v2fly/v2ray-core/v5/main/z/sirillm"
)

func TestEgressTapShouldTapSiriLLMWithoutGeneralMitm(t *testing.T) {
	ca, err := newCAForProfile(rvstore.DefaultMitmProfile())
	if err != nil {
		t.Fatalf("newCAForProfile: %v", err)
	}
	// 通用 MITM 关闭、OutboundTags 为空
	profile := rvstore.DefaultMitmProfile()
	profile.Enabled = false

	eng := NewEgressTapEngine(profile, ca, nil, nil, nil, nil, nil)
	defer eng.Close()

	siri := &sirillm.Engine{}
	sp := rvstore.DefaultSiriLLMProfile()
	sp.Enabled = true
	siri.Apply(sp)
	eng.SetSiriLLM(siri)

	if !eng.Active() {
		t.Fatal("expected EgressTapEngine to be active when SiriLLM is enabled")
	}

	siriDest := v2net.TCPDestination(v2net.DomainAddress(sirillm.SiriHost), 443)
	if !eng.ShouldTap("direct", siriDest) {
		t.Fatal("expected ShouldTap=true for SiriHost on any outbound when SiriLLM is enabled")
	}
	oauthDest := v2net.TCPDestination(v2net.DomainAddress(sirillm.OAuthHost), 443)
	if !eng.ShouldTap("proxy", oauthDest) {
		t.Fatal("expected ShouldTap=true for OAuthHost")
	}
	otherDest := v2net.TCPDestination(v2net.DomainAddress("example.com"), 443)
	if eng.ShouldTap("direct", otherDest) {
		t.Fatal("expected ShouldTap=false for non-Siri host when general MITM is disabled")
	}
}
