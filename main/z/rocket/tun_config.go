package rocket

import (
	pb "github.com/v2fly/v2ray-core/v5/main/z/proto"
)

// ConfigHasTUN reports whether any running or cached v2fly JSON enables services.tun.
func ConfigHasTUN(rs *RS, cached *pb.GetConfigRes) bool {
	if rs != nil {
		for key, srv := range rs.ServerSnapshot() {
			if srv != nil && srv.RawJSON != "" && getParsedServerMeta(key, srv.RawJSON).hasTUN {
				return true
			}
		}
	}
	if cached != nil {
		for _, item := range cached.Config {
			if item != nil && item.Config != "" && getParsedServerMeta(item.Key, item.Config).hasTUN {
				return true
			}
		}
	}
	return false
}
