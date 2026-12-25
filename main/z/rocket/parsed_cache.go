package rocket

import (
	"sync"

	"github.com/v2fly/v2ray-core/v5/main/z/tunctl"
)

const maxParsedMetaCacheEntries = 32

type parsedMetaKey struct {
	serverKey string
	raw       string
}

type parsedServerMeta struct {
	outbounds []OutboundSnapshot
	inbounds  []InboundSnapshot
	hasTUN    bool
}

var (
	parsedMetaMu    sync.RWMutex
	parsedMetaCache = make(map[parsedMetaKey]parsedServerMeta)
)

func getParsedServerMeta(serverKey, raw string) parsedServerMeta {
	key := parsedMetaKey{serverKey: serverKey, raw: raw}
	parsedMetaMu.RLock()
	meta, ok := parsedMetaCache[key]
	parsedMetaMu.RUnlock()
	if ok {
		return meta
	}

	meta = parsedServerMeta{
		outbounds: ParseOutbounds(serverKey, raw),
		inbounds:  ParseInbounds(serverKey, raw),
		hasTUN:    raw != "" && tunctl.HasTUNService(raw),
	}

	parsedMetaMu.Lock()
	if len(parsedMetaCache) >= maxParsedMetaCacheEntries {
		clear(parsedMetaCache)
	}
	parsedMetaCache[key] = meta
	parsedMetaMu.Unlock()
	return meta
}
