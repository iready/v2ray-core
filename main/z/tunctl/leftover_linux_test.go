//go:build linux

package tunctl

import "testing"

func TestIsNumberedTun(t *testing.T) {
	if !isNumberedTun("tun0") || !isNumberedTun("tun124") {
		t.Fatal("tunN")
	}
	if isNumberedTun("tun") || isNumberedTun("tunl0") || isNumberedTun("eth0") || isNumberedTun("tunnel") {
		t.Fatal("non tunN")
	}
}

func TestLinuxCustomTunIPHelpers(t *testing.T) {
	if got := rocketTunNetworkFor("", 0).String(); got != "100.127.0.0/30" {
		t.Fatalf("default rocketTunNetworkFor=%q want 100.127.0.0/30", got)
	}
	if got := rocketTunNetworkFor("100.88.0.1", 30).String(); got != "100.88.0.0/30" {
		t.Fatalf("custom rocketTunNetworkFor=%q want 100.88.0.0/30", got)
	}
	if got := linuxTunPeerGatewayForIP("100.88.0.1"); got != "100.88.0.2" {
		t.Fatalf("linuxTunPeerGatewayForIP=%q want 100.88.0.2", got)
	}
}
