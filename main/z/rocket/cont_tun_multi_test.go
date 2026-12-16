package rocket

import (
	"encoding/json"
	"testing"

	pb "github.com/v2fly/v2ray-core/v5/main/z/proto"
	"github.com/v2fly/v2ray-core/v5/main/z/rvstore"
	"github.com/v2fly/v2ray-core/v5/main/z/tunctl"
)

func TestToV2ConfigStripsNonOwnerTunFromRawJSONAndAppliesBind(t *testing.T) {
	t.Cleanup(func() {
		tunctl.SetUserDisabled(false)
		tunctl.ResetBindInterface()
		tunctl.DisableDialBind()
	})
	itemWithTun := func(outTag string) string {
		return `{
			"services": {"tun": {"tag": "tun-in"}},
			"inbounds": [{"tag": "socks-in", "listen": "127.0.0.1", "port": 10808, "protocol": "socks"}],
			"outbounds": [
				{"protocol": "freedom", "tag": "` + outTag + `"}
			],
			"routing": {
				"rules": [
					{"type": "field", "domain": ["geosite:gfw"], "outboundTag": "` + outTag + `"}
				]
			}
		}`
	}
	rs := &RS{
		TunProfileFunc: func() rvstore.TunProfile {
			return rvstore.TunProfile{
				Use:           true,
				TunOwnerKey:   "owner",
				BindInterface: "eth0",
			}
		},
	}
	servers, err := rs.ToV2Config(&pb.GetConfigRes{
		R:       &pb.R{Code: pb.Code_OK},
		Version: 1,
		Config: []*pb.ConfigItem{
			{Key: "owner", Config: itemWithTun("direct_a"), Version: 1},
			{Key: "extra", Config: itemWithTun("direct_b"), Version: 1},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	nonOwner := servers["extra"]
	if nonOwner == nil {
		t.Fatal("missing non-owner server extra")
	}
	if nonOwner.IsTunOwner {
		t.Fatal("extra must not be TUN owner")
	}
	if tunctl.HasTUNService(nonOwner.RawJSON) {
		t.Fatalf("non-owner RawJSON must strip services.tun: %s", nonOwner.RawJSON)
	}
	if err := applyOutboundBindToServer(nonOwner, "eth0"); err != nil {
		t.Fatalf("applyOutboundBindToServer: %v", err)
	}
	if tunctl.HasTUNService(nonOwner.RawJSON) {
		t.Fatalf("applyOutboundBindToServer re-introduced services.tun: %s", nonOwner.RawJSON)
	}
	var doc map[string]interface{}
	if err := json.Unmarshal([]byte(nonOwner.RawJSON), &doc); err != nil {
		t.Fatal(err)
	}
	ob := doc["outbounds"].([]interface{})[0].(map[string]interface{})
	stream := ob["streamSettings"].(map[string]interface{})
	sockopt := stream["sockopt"].(map[string]interface{})
	if sockopt["bindToDevice"] != "eth0" {
		t.Fatalf("bindToDevice=%v want eth0", sockopt["bindToDevice"])
	}
}
