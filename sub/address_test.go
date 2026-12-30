package sub

import (
	"encoding/json"
	"testing"

	"github.com/mhsanaei/3x-ui/v2/database/model"
)

func TestResolveInboundAddress(t *testing.T) {
	s := &SubService{address: "server.example"}
	for listen, want := range map[string]string{
		"": "server.example", "0.0.0.0": "server.example", "::": "server.example", "::0": "server.example",
		"127.0.0.1": "server.example", "::1": "server.example", "localhost": "server.example",
		"[::]": "server.example", "[::1]": "server.example", "/run/xray.sock": "server.example", "@abstract": "server.example",
		"192.0.2.7": "192.0.2.7", "node.example": "node.example",
		"[2001:db8::7]": "2001:db8::7",
	} {
		if got := s.resolveInboundAddress(&model.Inbound{Listen: listen}); got != want {
			t.Errorf("listen %q gave %q, want %q", listen, got, want)
		}
	}
}

func TestSpiderX(t *testing.T) {
	for typed, keep := range map[string]bool{"": false, "/": false, "/my/path": true} {
		var stream map[string]any
		raw, _ := json.Marshal(map[string]any{"realitySettings": map[string]any{"settings": map[string]any{"spiderX": typed}}})
		if err := json.Unmarshal(raw, &stream); err != nil {
			t.Fatal(err)
		}
		params := map[string]string{}
		applyShareRealityParams(stream, params, "a@b")
		if keep && params["spx"] != typed || !keep && len(params["spx"]) < 2 {
			t.Errorf("spiderX %q gave %q", typed, params["spx"])
		}
	}
}

func TestClientSpiderXIsStable(t *testing.T) {
	first, again := clientSpiderX("a@b/s"), clientSpiderX("a@b/s")
	if first != again || first == clientSpiderX("c@d/s") {
		t.Error("spiderX must be the client's own and the same on every fetch")
	}
}
