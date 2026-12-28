package sub

import "testing"

func TestClashTransportsAndNames(t *testing.T) {
	s := &SubClashService{}
	proxy := map[string]any{}
	stream := map[string]any{"httpupgradeSettings": map[string]any{"path": "/u", "host": "h"}}
	if !s.applyTransport(proxy, "httpupgrade", stream) || proxy["network"] != "ws" ||
		proxy["ws-opts"].(map[string]any)["v2ray-http-upgrade"] != true {
		t.Error("httpupgrade:", proxy)
	}
	stream = map[string]any{"xhttpSettings": map[string]any{"path": "/x", "mode": "auto"}}
	if !s.applyTransport(proxy, "xhttp", stream) || proxy["xhttp-opts"].(map[string]any)["mode"] != "auto" {
		t.Error("xhttp:", proxy)
	}
	proxies := []map[string]any{{"name": "a"}, {"name": "a"}, {"name": "DIRECT"}}
	uniqueNames(proxies)
	if proxies[1]["name"] != "a 2" || proxies[2]["name"] != "DIRECT 2" {
		t.Error("names:", proxies)
	}
}
