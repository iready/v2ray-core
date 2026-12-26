package standard

import (
	"strings"
	"sync"

	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"

	"github.com/v2fly/v2ray-core/v5/app/router/routercommon"
	"github.com/v2fly/v2ray-core/v5/common/platform/filesystem"
	"github.com/v2fly/v2ray-core/v5/infra/conf/geodata"
)

//go:generate go run github.com/v2fly/v2ray-core/v5/common/errors/errorgen

func equalFoldBytes(b []byte, s string) bool {
	if len(b) != len(s) {
		return false
	}
	for i := 0; i < len(b); i++ {
		c1 := b[i]
		c2 := s[i]
		if c1 == c2 {
			continue
		}
		if c1 >= 'A' && c1 <= 'Z' {
			c1 += 'a' - 'A'
		}
		if c2 >= 'A' && c2 <= 'Z' {
			c2 += 'a' - 'A'
		}
		if c1 != c2 {
			return false
		}
	}
	return true
}

func matchEntryCountryCode(msg []byte, wantCode string) (matched bool, ok bool) {
	b := msg
	for len(b) > 0 {
		num, typ, n := protowire.ConsumeTag(b)
		if n < 0 {
			return false, false
		}
		b = b[n:]
		if num == 1 && typ == protowire.BytesType {
			val, m := protowire.ConsumeBytes(b)
			if m < 0 {
				return false, false
			}
			return equalFoldBytes(val, wantCode), true
		}
		m := protowire.ConsumeFieldValue(num, typ, b)
		if m < 0 {
			return false, false
		}
		b = b[m:]
	}
	return false, true
}

func extractGeoEntryBytes(raw []byte, wantCode string) (entry []byte, wireOK bool) {
	b := raw
	for len(b) > 0 {
		num, typ, n := protowire.ConsumeTag(b)
		if n < 0 {
			return nil, false
		}
		b = b[n:]
		if num == 1 && typ == protowire.BytesType {
			msg, m := protowire.ConsumeBytes(b)
			if m < 0 {
				return nil, false
			}
			b = b[m:]
			matched, ok := matchEntryCountryCode(msg, wantCode)
			if !ok {
				return nil, false
			}
			if matched {
				return msg, true
			}
			continue
		}
		m := protowire.ConsumeFieldValue(num, typ, b)
		if m < 0 {
			return nil, false
		}
		b = b[m:]
	}
	return nil, true
}

func loadIP(filename, country string) ([]*routercommon.CIDR, error) {
	geoipBytes, err := filesystem.ReadAsset(filename)
	if err != nil {
		return nil, newError("failed to open file: ", filename).Base(err)
	}
	if entry, wireOK := extractGeoEntryBytes(geoipBytes, country); wireOK {
		if entry == nil {
			return nil, newError("country not found in ", filename, ": ", country)
		}
		var geoip routercommon.GeoIP
		if err := proto.Unmarshal(entry, &geoip); err != nil {
			return nil, err
		}
		return geoip.Cidr, nil
	}

	var geoipList routercommon.GeoIPList
	if err := proto.Unmarshal(geoipBytes, &geoipList); err != nil {
		return nil, err
	}
	for _, geoip := range geoipList.Entry {
		if strings.EqualFold(geoip.CountryCode, country) {
			return geoip.Cidr, nil
		}
	}
	return nil, newError("country not found in ", filename, ": ", country)
}

func loadSite(filename, list string) ([]*routercommon.Domain, error) {
	geositeBytes, err := filesystem.ReadAsset(filename)
	if err != nil {
		return nil, newError("failed to open file: ", filename).Base(err)
	}
	if entry, wireOK := extractGeoEntryBytes(geositeBytes, list); wireOK {
		if entry == nil {
			return nil, newError("list not found in ", filename, ": ", list)
		}
		var site routercommon.GeoSite
		if err := proto.Unmarshal(entry, &site); err != nil {
			return nil, err
		}
		return site.Domain, nil
	}

	var geositeList routercommon.GeoSiteList
	if err := proto.Unmarshal(geositeBytes, &geositeList); err != nil {
		return nil, err
	}
	for _, site := range geositeList.Entry {
		if strings.EqualFold(site.CountryCode, list) {
			return site.Domain, nil
		}
	}
	return nil, newError("list not found in ", filename, ": ", list)
}

type standardLoader struct {
	mu    sync.Mutex
	sites map[string][]*routercommon.Domain
	ips   map[string][]*routercommon.CIDR
}

func (d *standardLoader) LoadSite(filename, list string) ([]*routercommon.Domain, error) {
	key := filename + "\x00" + strings.ToLower(strings.TrimSpace(list))
	d.mu.Lock()
	if cached, ok := d.sites[key]; ok {
		d.mu.Unlock()
		return cached, nil
	}
	d.mu.Unlock()

	res, err := loadSite(filename, list)
	if err != nil {
		return nil, err
	}
	d.mu.Lock()
	if d.sites == nil {
		d.sites = make(map[string][]*routercommon.Domain)
	}
	d.sites[key] = res
	d.mu.Unlock()
	return res, nil
}

func (d *standardLoader) LoadIP(filename, country string) ([]*routercommon.CIDR, error) {
	key := filename + "\x00" + strings.ToLower(strings.TrimSpace(country))
	d.mu.Lock()
	if cached, ok := d.ips[key]; ok {
		d.mu.Unlock()
		return cached, nil
	}
	d.mu.Unlock()

	res, err := loadIP(filename, country)
	if err != nil {
		return nil, err
	}
	d.mu.Lock()
	if d.ips == nil {
		d.ips = make(map[string][]*routercommon.CIDR)
	}
	d.ips[key] = res
	d.mu.Unlock()
	return res, nil
}

func init() {
	geodata.RegisterGeoDataLoaderImplementationCreator("standard", func() geodata.LoaderImplementation {
		return &standardLoader{}
	})
}
