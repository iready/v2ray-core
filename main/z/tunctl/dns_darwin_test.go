//go:build darwin

package tunctl

import (
	"reflect"
	"testing"
)

func TestParseDarwinNetworkServiceOrder(t *testing.T) {
	sample := `An asterisk (*) denotes that a network service is disabled.
(1) Thunderbolt Bridge
(Hardware Port: Thunderbolt Bridge, Device: bridge0)

(2) Wi-Fi
(Hardware Port: Wi-Fi, Device: en0)

(*) USB 10/100/1000 LAN
(Hardware Port: USB 10/100/1000 LAN, Device: en5)
`
	gotServices, gotMap := parseDarwinNetworkServiceOrder(sample)
	wantServices := []string{"Thunderbolt Bridge", "Wi-Fi"}
	wantMap := map[string]string{
		"Thunderbolt Bridge": "bridge0",
		"Wi-Fi":              "en0",
	}
	if !reflect.DeepEqual(gotServices, wantServices) {
		t.Fatalf("parseDarwinNetworkServiceOrder services = %v, want %v", gotServices, wantServices)
	}
	if !reflect.DeepEqual(gotMap, wantMap) {
		t.Fatalf("parseDarwinNetworkServiceOrder map = %#v, want %#v", gotMap, wantMap)
	}
}

func TestSelectDarwinDNSServicesPrioritizesDefaultAndSkipsInactive(t *testing.T) {
	services := []string{"Thunderbolt Bridge", "USB Ethernet", "Wi-Fi"}
	svcToDev := map[string]string{
		"Thunderbolt Bridge": "bridge0",
		"USB Ethernet":       "en5",
		"Wi-Fi":              "en0",
	}
	isActive := func(dev string) bool {
		return dev == "en0" || dev == "en5"
	}

	active, inactive := selectDarwinDNSServices(services, svcToDev, "en0", isActive)
	wantActive := []string{"Wi-Fi", "USB Ethernet"}
	wantInactive := []string{"Thunderbolt Bridge"}
	if !reflect.DeepEqual(active, wantActive) {
		t.Fatalf("active = %v, want %v", active, wantActive)
	}
	if !reflect.DeepEqual(inactive, wantInactive) {
		t.Fatalf("inactive = %v, want %v", inactive, wantInactive)
	}

	// 无设备映射时回退保留全部服务
	fbActive, fbInactive := selectDarwinDNSServices(services, nil, "en0", isActive)
	if !reflect.DeepEqual(fbActive, services) || len(fbInactive) != 0 {
		t.Fatalf("fallback = (%v, %v), want (%v, [])", fbActive, fbInactive, services)
	}
}
