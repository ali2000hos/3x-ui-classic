package sub

import (
	"reflect"
	"testing"
)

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

func TestXhttpClashOpts(t *testing.T) {
	opts := xhttpClashOpts(map[string]any{
		"path": "/x", "headers": map[string]any{"Host": "h", "X-A": "1"},
		"sessionPlacement": "cookie", "sessionKey": "sid", "scMinPostsIntervalMs": "30",
		"xPaddingObfsMode": true, "xPaddingKey": "k", "noSSEHeader": true,
	})
	want := map[string]any{
		"path": "/x", "host": "h", "headers": map[string]any{"X-A": "1"},
		"session-placement": "cookie", "session-key": "sid",
		"x-padding-obfs-mode": true, "x-padding-key": "k",
	}
	if !reflect.DeepEqual(opts, want) {
		t.Error(opts)
	}
}

func TestClashMihomoExtras(t *testing.T) {
	stream := map[string]any{"tcpSettings": map[string]any{"header": map[string]any{
		"type": "http", "request": map[string]any{"path": []any{"/"}, "headers": map[string]any{"Host": []any{"h"}}},
	}}}
	opts, ok := obfsPlugin(stream)
	if !ok || opts["host"] != "h" || opts["mode"] != "http" {
		t.Error("obfs:", opts, ok)
	}
	if legacyClashProxy(map[string]any{"type": "ss", "cipher": "aes-128-gcm", "plugin": "obfs"}) != nil {
		t.Error("obfs node reached the legacy list")
	}
	stream["tcpSettings"].(map[string]any)["header"].(map[string]any)["request"] = map[string]any{"path": "/abc"}
	if _, ok := obfsPlugin(stream); ok {
		t.Error("obfs for a path mihomo cannot ask for")
	}
	reuse := xhttpClashOpts(map[string]any{"xmux": map[string]any{"maxConcurrency": "16-32", "maxConnections": 0.0, "hMaxReusableSecs": 1000000.0}})["reuse-settings"]
	want := map[string]any{"max-concurrency": "16-32", "h-max-reusable-secs": "1000000"}
	if !reflect.DeepEqual(reuse, want) {
		t.Error("xmux:", reuse)
	}
}
