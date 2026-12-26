package dns

import (
	"net/netip"
	"testing"

	core "github.com/v2fly/v2ray-core/v5"
	"github.com/v2fly/v2ray-core/v5/app/dispatcher"
	"github.com/v2fly/v2ray-core/v5/app/dns/fakedns"
	"github.com/v2fly/v2ray-core/v5/app/policy"
	"github.com/v2fly/v2ray-core/v5/app/proxyman"
	_ "github.com/v2fly/v2ray-core/v5/app/proxyman/inbound"
	_ "github.com/v2fly/v2ray-core/v5/app/proxyman/outbound"
	"github.com/v2fly/v2ray-core/v5/common/net"
	"github.com/v2fly/v2ray-core/v5/common/serial"
	dnsfeat "github.com/v2fly/v2ray-core/v5/features/dns"
	"google.golang.org/protobuf/types/known/anypb"
)

func TestBroadCNGeoSiteDoesNotShadowFakeDNS(t *testing.T) {
	dnsCfg := &Config{
		FakeDns: &fakedns.FakeDnsPoolMulti{
			Pools: []*fakedns.FakeDnsPool{
				{IpPool: "198.18.0.0/16", LruSize: 1024},
			},
		},
		NameServer: []*NameServer{
			{
				Address: &net.Endpoint{
					Network: net.Network_UDP,
					Address: &net.IPOrDomain{Address: &net.IPOrDomain_Ip{Ip: []byte{127, 0, 0, 1}}},
					Port:    53,
				},
				Tag: "cn-dns",
				PrioritizedDomain: []*NameServer_PriorityDomain{
					{Type: DomainMatchingType_Full, Domain: "www.gstatic.com"},
					{Type: DomainMatchingType_Full, Domain: "ssl.gstatic.com"},
					{Type: DomainMatchingType_Full, Domain: "fonts.gstatic.com"},
					{Type: DomainMatchingType_Full, Domain: "o.pki.goog"},
					{Type: DomainMatchingType_Full, Domain: "safebrowsing.googleapis.com"},
					{Type: DomainMatchingType_Subdomain, Domain: "baidu.com"},
					{Type: DomainMatchingType_Full, Domain: "time.google.com"},
				},
				OriginalRules: []*NameServer_OriginalRule{
					{Rule: "geosite:cn", Size: 6},
					{Rule: "full:time.google.com", Size: 1},
				},
			},
			{
				Address: &net.Endpoint{
					Network: net.Network_Unknown,
					Address: &net.IPOrDomain{Address: &net.IPOrDomain_Domain{Domain: "fakedns"}},
				},
				SkipFallback: true,
				PrioritizedDomain: []*NameServer_PriorityDomain{
					{Type: DomainMatchingType_Subdomain, Domain: "gstatic.com"},
					{Type: DomainMatchingType_Subdomain, Domain: "google.com"},
					{Type: DomainMatchingType_Subdomain, Domain: "googleapis.com"},
					{Type: DomainMatchingType_Subdomain, Domain: "pki.goog"},
				},
				OriginalRules: []*NameServer_OriginalRule{
					{Rule: "geosite:gfw", Size: 4},
				},
			},
		},
	}

	inst, err := core.New(&core.Config{
		App: []*anypb.Any{
			serial.ToTypedMessage(dnsCfg),
			serial.ToTypedMessage(&dispatcher.Config{}),
			serial.ToTypedMessage(&proxyman.InboundConfig{}),
			serial.ToTypedMessage(&proxyman.OutboundConfig{}),
			serial.ToTypedMessage(&policy.Config{}),
		},
	})
	if err != nil {
		t.Fatalf("core.New failed: %v", err)
	}
	if err := inst.Start(); err != nil {
		t.Fatalf("inst.Start failed: %v", err)
	}
	defer inst.Close()

	d := inst.GetFeature(dnsfeat.ClientType()).(*DNS)
	fakePool := netip.MustParsePrefix("198.18.0.0/16")
	fakeClient := d.AsFakeDNSClient().(dnsfeat.IPv4Lookup)

	for _, host := range []string{
		"www.gstatic.com",
		"ssl.gstatic.com",
		"fonts.gstatic.com",
		"o.pki.goog",
		"safebrowsing.googleapis.com",
	} {
		ips, err := fakeClient.LookupIPv4(host)
		if err != nil {
			t.Fatalf("LookupIPv4(%s) failed: %v", host, err)
		}
		if len(ips) == 0 {
			t.Fatalf("LookupIPv4(%s) returned empty IPs", host)
		}
		addr, ok := netip.AddrFromSlice(ips[0])
		if !ok || !fakePool.Contains(addr.Unmap()) {
			t.Fatalf("LookupIPv4(%s) = %v, want FakeIP in %s", host, ips, fakePool)
		}
	}

	// Domestic CN domain and explicit non-broad bypass rule must NOT be routed to FakeDNS.
	for _, host := range []string{"baidu.com", "time.google.com"} {
		clients := d.sortClients(host, dnsfeat.IPOption{IPv4Enable: true, FakeEnable: true})
		if len(clients) == 0 {
			t.Fatalf("sortClients(%s) returned empty", host)
		}
		if isFakeDNS(clients[0].server) {
			t.Fatalf("sortClients(%s) selected fakedns first, want cn-dns", host)
		}
	}
}
