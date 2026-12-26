package standard

import (
	"testing"

	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"

	"github.com/v2fly/v2ray-core/v5/app/router/routercommon"
)

func TestExtractGeoEntryBytesExactAndCaseInsensitive(t *testing.T) {
	list := &routercommon.GeoSiteList{
		Entry: []*routercommon.GeoSite{
			{
				CountryCode: "US",
				Domain: []*routercommon.Domain{
					{Type: routercommon.Domain_RootDomain, Value: "example.us"},
				},
			},
			{
				CountryCode: "CN",
				Domain: []*routercommon.Domain{
					{Type: routercommon.Domain_RootDomain, Value: "baidu.com"},
					{Type: routercommon.Domain_Full, Value: "www.qq.com"},
				},
			},
		},
	}
	raw, err := proto.Marshal(list)
	if err != nil {
		t.Fatal(err)
	}

	entry, ok := extractGeoEntryBytes(raw, "cn")
	if !ok || entry == nil {
		t.Fatalf("expected entry for cn, got ok=%v entry=%v", ok, entry)
	}
	var got routercommon.GeoSite
	if err := proto.Unmarshal(entry, &got); err != nil {
		t.Fatal(err)
	}
	if got.CountryCode != "CN" || len(got.Domain) != 2 || got.Domain[0].Value != "baidu.com" {
		t.Fatalf("unexpected decoded GeoSite: %+v", got)
	}

	missing, ok := extractGeoEntryBytes(raw, "jp")
	if !ok || missing != nil {
		t.Fatalf("expected (nil, true) for missing code, got (%v, %v)", missing, ok)
	}
}

func TestExtractGeoEntryBytesNonFirstField1AndInvalidWire(t *testing.T) {
	// Build a GeoSite message where field 2 (domain) precedes field 1 (country_code).
	domBytes, err := proto.Marshal(&routercommon.Domain{Type: routercommon.Domain_Full, Value: "google.com"})
	if err != nil {
		t.Fatal(err)
	}
	var inner []byte
	inner = protowire.AppendTag(inner, 2, protowire.BytesType)
	inner = protowire.AppendBytes(inner, domBytes)
	inner = protowire.AppendTag(inner, 1, protowire.BytesType)
	inner = protowire.AppendString(inner, "GFW")

	var outer []byte
	outer = protowire.AppendTag(outer, 1, protowire.BytesType)
	outer = protowire.AppendBytes(outer, inner)

	entry, ok := extractGeoEntryBytes(outer, "gfw")
	if !ok || entry == nil {
		t.Fatalf("expected match when field 1 is non-first, got ok=%v entry=%v", ok, entry)
	}
	var got routercommon.GeoSite
	if err := proto.Unmarshal(entry, &got); err != nil {
		t.Fatal(err)
	}
	if got.CountryCode != "GFW" || len(got.Domain) != 1 || got.Domain[0].Value != "google.com" {
		t.Fatalf("unexpected decoded GeoSite: %+v", got)
	}

	// Corrupt wire should return wireOK=false so caller can fallback.
	if _, ok := extractGeoEntryBytes([]byte{0xff, 0xff}, "gfw"); ok {
		t.Fatal("expected wireOK=false on corrupt protobuf")
	}
}

func TestStandardLoaderPerLoaderCache(t *testing.T) {
	l := &standardLoader{
		sites: map[string][]*routercommon.Domain{
			"geosite.dat\x00cn": {{Type: routercommon.Domain_Full, Value: "cached.cn"}},
		},
		ips: map[string][]*routercommon.CIDR{
			"geoip.dat\x00cn": {{Ip: []byte{1, 2, 3, 4}, Prefix: 24}},
		},
	}
	domains, err := l.LoadSite("geosite.dat", "CN")
	if err != nil || len(domains) != 1 || domains[0].Value != "cached.cn" {
		t.Fatalf("LoadSite cache miss/mismatch: domains=%v err=%v", domains, err)
	}
	cidrs, err := l.LoadIP("geoip.dat", "CN")
	if err != nil || len(cidrs) != 1 || cidrs[0].Prefix != 24 {
		t.Fatalf("LoadIP cache miss/mismatch: cidrs=%v err=%v", cidrs, err)
	}
}
