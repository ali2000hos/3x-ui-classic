package sub

import (
	"reflect"
	"testing"

	"github.com/mhsanaei/3x-ui/v2/database/model"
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

// Each case is what a real Mihomo 1.19.36 needed to reach the Xray server.
func TestClashReachesXray(t *testing.T) {
	s := &SubClashService{SubService: &SubService{remarkModel: "-ieo"}}
	build := func(protocol model.Protocol, settings, stream string) map[string]any {
		in := &model.Inbound{Listen: "e.example", Port: 443, Protocol: protocol, Settings: settings, StreamSettings: stream}
		return s.buildProxy(in, model.Client{Email: "a", ID: testUUID, Password: "p", Security: "zero"}, s.streamData(stream), "")
	}
	tcp := `{"network":"tcp","security":"none"}`
	if p := build(model.VMESS, `{}`, tcp); p["cipher"] != "auto" {
		t.Error("vmess cipher:", p)
	}
	for method, want := range map[string]string{
		"chacha20-poly1305": "chacha20-ietf-poly1305", "xchacha20-poly1305": "xchacha20-ietf-poly1305",
		"aes-256-gcm": "aes-256-gcm", "2022-blake3-chacha20-poly1305": "2022-blake3-chacha20-poly1305",
	} {
		if p := build(model.Shadowsocks, `{"method":"`+method+`","network":"tcp,udp"}`, tcp); p["cipher"] != want {
			t.Error(method, p)
		}
	}
	reality := `{"network":"grpc","security":"reality","realitySettings":{"serverNames":["r.example"],"settings":{"publicKey":"k"}}}`
	if p := build(model.Trojan, `{}`, reality); p["sni"] != "r.example" {
		t.Error("trojan sni:", p)
	}
	mask := func(kind string) string {
		return `{"network":"tcp","security":"none","finalmask":{"tcp":[{"type":"` + kind + `"}]}}`
	}
	for _, kind := range []string{"fragment", "filter", "proxy-protocol"} {
		if build(model.VLESS, `{}`, mask(kind)) == nil {
			t.Error("needs nothing from the client:", kind)
		}
	}
	vmess := &model.Inbound{Listen: "e.example", Port: 443, Protocol: model.VMESS, Settings: `{"clients":[{"email":"a","id":"` + testUUID + `"}]}`, StreamSettings: reality}
	if link := s.SubService.genVmessLink(vmess, "a"); link != "" || build(model.VMESS, `{}`, reality)["reality-opts"] == nil {
		t.Error("VMess with REALITY belongs in Clash only:", link)
	}
	for name, p := range map[string]map[string]any{
		"sudoku":  build(model.VLESS, `{}`, mask("sudoku")),
		"ss udp":  build(model.Shadowsocks, `{"method":"aes-256-gcm","network":"udp"}`, tcp),
		"ss tls":  build(model.Shadowsocks, `{"method":"aes-256-gcm"}`, `{"network":"tcp","security":"tls"}`),
		"ss grpc": build(model.Shadowsocks, `{"method":"aes-256-gcm"}`, `{"network":"grpc","security":"none"}`),
	} {
		if p != nil {
			t.Error("unreachable entry handed out:", name, p)
		}
	}
	down := clashDownloadSettings(map[string]any{"security": "reality", "realitySettings": map[string]any{"publicKey": "k"}})
	if down["reality-opts"].(map[string]any)["support-x25519mlkem768"] != true {
		t.Error("split download:", down)
	}
}

// The /clash route must carry what the Mihomo export carries.
func TestClashRouteTUICAndXHTTP3(t *testing.T) {
	s := &SubClashService{SubService: &SubService{remarkModel: "-ieo"}}
	client := model.Client{Email: "a", ID: testUUID, Password: "p"}
	in := &model.Inbound{Listen: "e.example", Port: 443, Protocol: model.TUIC,
		Settings: `{"sni":"e.example","clients":[{"email":"a","id":"` + testUUID + `","password":"p"}]}`}
	if p := s.getProxies(in, client, "e.example", false); len(p) != 1 || p[0]["type"] != "tuic" {
		t.Error("tuic:", p)
	}
	in = &model.Inbound{Port: 443, Protocol: model.VLESS, Settings: `{}`,
		StreamSettings: `{"network":"xhttp","security":"tls","xhttpSettings":{"path":"/"},"tlsSettings":{"serverName":"e.example","alpn":["h3"]}}`}
	if p := s.getProxies(in, client, "e.example", false); len(p) != 1 || !reflect.DeepEqual(p[0]["alpn"], []string{"h3"}) {
		t.Error("xhttp over h3:", p)
	}
}
