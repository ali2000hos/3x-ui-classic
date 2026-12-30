package service

import (
	"testing"

	"github.com/mhsanaei/3x-ui/v2/database/model"
	"github.com/mhsanaei/3x-ui/v2/xray"
)

func TestListenOverlaps(t *testing.T) {
	v6only := inboundBind(&model.Inbound{Listen: "::", StreamSettings: `{"sockopt":{"V6Only":true}}`})
	dual := bindAddr{listen: "::"}
	v4 := bindAddr{listen: "10.0.0.2"}
	for _, c := range []struct {
		a, b bindAddr
		want bool
	}{
		{dual, v4, true},
		{dual, bindAddr{listen: "0.0.0.0"}, true},
		{v6only, v4, false},
		{v6only, bindAddr{listen: "fd00::1"}, true},
		{v6only, bindAddr{listen: "0.0.0.0"}, true},
		{v4, bindAddr{listen: "10.0.0.3"}, false},
		{v4, bindAddr{listen: "fd00::1"}, false},
		{v4, v4, true},
		{dual, bindAddr{listen: "/run/x.sock"}, true},
		{v4, bindAddr{listen: "/run/x.sock"}, false},
		{inboundBind(&model.Inbound{Listen: "[::]"}), v4, true},
		{inboundBind(&model.Inbound{Listen: "[fd00::1]"}), bindAddr{listen: "fd00::1"}, true},
	} {
		if got := listenOverlaps(c.a, c.b); got != c.want || listenOverlaps(c.b, c.a) != c.want {
			t.Error(c.a, c.b, got)
		}
	}
}

func TestMergeLiveInbounds(t *testing.T) {
	inbound := func(tag string, port int) xray.InboundConfig { return xray.InboundConfig{Tag: tag, Port: port} }
	got := mergeLiveInbounds(
		[]xray.InboundConfig{inbound("api", 1), inbound("panel-egress", 2), inbound("inbound-3", 3)},
		[]xray.InboundConfig{inbound("api", 9), inbound("inbound-4", 4)})
	if len(got) != 3 || got[0].Port != 1 || got[1].Port != 2 || got[2].Tag != "inbound-4" {
		t.Error(got)
	}
}
