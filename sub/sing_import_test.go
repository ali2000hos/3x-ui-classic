package sub

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/mhsanaei/3x-ui/v2/web/controller"
)

func TestSingImport(t *testing.T) {
	link := "vless://" + testUUID + "@example.org:443?security=tls&sni=example.org&type=ws&path=%2Fa#outer"
	clash := "proxies:\n  - {name: abc, type: vless, server: example.org, port: 443, uuid: " + testUUID + ", tls: true, servername: example.org}\n"
	xray := `[{"outbounds":[{"protocol":"vless","settings":{"vnext":[{"address":"example.org","port":443,"users":[{"id":"` + testUUID + `","encryption":"none"}]}]},"streamSettings":{"network":"grpc","grpcSettings":{"serviceName":"svc"},"security":"tls","tlsSettings":{"serverName":"example.org"}}},{"protocol":"freedom"}]}]`
	for name, src := range map[string]string{
		"plain":  link + "\n" + link + "\nhapp://routing/off",
		"base64": base64.RawStdEncoding.EncodeToString([]byte(link)),
		"vmess":  buildVmessLink(map[string]any{"add": "example.org", "port": "443", "id": testUUID, "tls": "tls", "net": "tcp"}),
		"clash":  clash,
		"xray":   xray,
		"native": `{"outbounds":[{"type":"direct","tag":"direct"},{"type":"anytls","server":"example.org","server_port":443,"password":"demo","tls":{"enabled":true}}],"experimental":{"clash_api":{"secret":"server-only"}}}`,
		"trojan": "trojan://demo@example.org:443?type=grpc&serviceName=test",
		"ss":     "ss://" + base64.RawURLEncoding.EncodeToString([]byte("aes-256-gcm:placeholder")) + "@example.org:444",
		"tuic":   "tuic://" + testUUID + ":placeholder@example.org:443?sni=example.org",
		"hy":     "hysteria2://demo@example.org:443",
		"anytls": "anytls://demo@example.org:443",
	} {
		t.Run(name, func(t *testing.T) {
			result, e := controller.ImportSingOutbounds(src)
			var rows []map[string]any
			if e != nil || json.Unmarshal([]byte(result), &rows) != nil || len(rows) != 1 || rows[0]["server"] != "example.org" || rows[0]["tag"] != "import-1" || strings.Contains(result, "server-only") {
				t.Fatal("preview", e)
			}
			singCheck(t, `{"outbounds":`+result+`}`)
		})
	}
}

func TestSingImportReject(t *testing.T) {
	for _, src := range []string{"https://127.0.0.1:1111/private-value", "https://user@example.com/private-value", "file:///tmp/private-value", "happ://routing/off", "vless://private-value@a:0", "vless://private-value@a:80", `{"type":"trojan","server":"a","server_port":22,"password":"private-value","tls":{"key_path":"/tmp/key"}}`, `{"type":"trojan","server":"a","server_port":22,"password":"private-value","tls":{"enabled":true,"insecure":true}}`, `{"type":"shadowsocks","server":"a","server_port":22,"password":"private-value","plugin":"x"}`, `{"type":"vless","server":"a","server_port":22,"uuid":"` + testUUID + `","detour":"unknown"}`, `{"type":"mixed","users":[]}`, `[null]`, strings.Repeat("a", externalMaxBody+1)} {
		if data, e := controller.ImportSingOutbounds(src); e == nil || data != "" || strings.Contains(e.Error(), "private-value") {
			t.Fatal("accepted invalid source or leaked secret")
		}
	}
}

func TestSingImportHTTPS(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "" || r.Header.Get("Cookie") != "" {
			t.Error("forwarded credentials")
		}
		w.Write([]byte("vless://" + testUUID + "@example.org:443"))
	}))
	defer server.Close()
	saved := externalClient
	externalClient = server.Client()
	defer func() { externalClient = saved }()
	if text, e := controller.ImportSingOutbounds(server.URL + "/token"); e != nil || !strings.Contains(text, "vless") || strings.Contains(text, "token") {
		t.Fatal("HTTPS preview", e)
	}
}

func TestSingReverse(t *testing.T) {
	for _, src := range []string{
		"vless://" + testUUID + "@example.org:443?security=tls&sni=example.org&type=httpupgrade&host=example.org&path=%2Fa#outer",
		buildVmessLink(map[string]any{"add": "example.org", "port": 443, "id": testUUID, "tls": "tls", "net": "grpc", "path": "test"}),
		"vless://" + testUUID + "@example.org:443?security=tls&sni=example.org&type=ws&path=%2Fa#outer",
		"tuic://" + testUUID + ":placeholder@example.org:443?sni=example.org",
		"ss://" + base64.RawURLEncoding.EncodeToString([]byte("aes-256-gcm:placeholder")) + "@example.org:444",
		"hysteria2://demo@example.org:443?obfs=salamander&obfs-password=example",
		"anytls://demo@example.org:443",
		`{"proxies":[{"type":"trojan","server":"example.org","port":443,"tls":true,"password":"fixture"}]}`,
	} {
		draft, err := importSingOutbounds(src)
		if err != nil {
			t.Fatal(err)
		}
		links, err := exportSingLinks(draft)
		if err != nil || !validGeneratedLink(links) {
			t.Fatal("reverse preview", draft, err)
		}
	}
	for _, src := range []string{
		`{"type":"trojan","server":"example.org","server_port":443,"password":"secret","tls":{"enabled":true,"ech":{"config_path":"/tmp/key"}}}`,
		`{"type":"trojan","server":"example.org","server_port":443,"password":"secret","tls":{"enabled":true,"reality":{"private_key":"server"}}}`,
	} {
		if _, err := importSingOutbounds(src); err == nil {
			t.Fatal("accepted private fields")
		}
	}
	if result, err := exportSingLinks(`[{"type":"trojan","server":"example.org","server_port":443,"password":"example","tls":{"enabled":true,"record_fragment":true}}]`); err == nil || result != "" {
		t.Fatal("lossy preview")
	}
}
func TestSingImportLossReport(t *testing.T) {
	const base = "vless://" + testUUID + "@example.org:443"
	for _, tc := range []struct{ source, problem string }{
		{base + "\nunknown://private-sentinel", "line 2"},
		{base + "\nvless://private-sentinel@bad:0", "2"},
		{base + "?security=tls&allowInsecure=true", "1"},
		{`{"outbounds":[{"type":"direct"},{"type":"trojan","detour":"private-sentinel"}]}`, "detour"},
	} {
		if data, e := importSingOutbounds(tc.source); data != "" || e == nil || !strings.Contains(e.Error(), tc.problem) || strings.Contains(e.Error(), "private-sentinel") {
			t.Fatal("unsafe or missing report", e)
		}
	}
	const src = `[{"type":"socks","server":"example.org","server_port":80,"username":"u","password":"private-sentinel"},{"type":"http","server":"example.org","server_port":443,"tls":{"enabled":true}}]`
	if data, e := exportSingLinks(src); data != "" || e == nil || !strings.Contains(e.Error(), "proxy 2 (http)") || strings.Contains(e.Error(), "private-sentinel") {
		t.Fatal("lossy report", e)
	}
}
func TestSingImportXrayProxies(t *testing.T) {
	for _, src := range []string{
		`{"protocol":"socks","settings":{"servers":[{"address":"example.org","port":443,"users":[{"user":"a","pass":"fixture"}]}]}}`,
		`{"protocol":"http","settings":{"address":"example.org","port":443,"user":"a","pass":"fixture"},"streamSettings":{"security":"tls","tlsSettings":{"serverName":"example.org"}}}`,
	} {
		draft, err := importSingOutbounds(src)
		var got []map[string]any
		if err != nil || json.Unmarshal([]byte(draft), &got) != nil || len(got) != 1 || got[0]["username"] != "a" || got[0]["password"] != "fixture" {
			t.Fatal("lost credentials", err)
		}
		singCheck(t, `{"outbounds":`+draft+`}`)
	}
}

func importOne(t *testing.T, source string) (map[string]any, string) {
	t.Helper()
	draft, err := importSingOutbounds(source)
	var rows []map[string]any
	if err != nil || json.Unmarshal([]byte(draft), &rows) != nil || len(rows) != 1 {
		t.Fatal(source, err)
	}
	singCheck(t, `{"outbounds":`+draft+`}`)
	return rows[0], draft
}

// Xray keeps the early data size in the path; sing-box would request it literally and get 404.
func TestSingEarlyData(t *testing.T) {
	for _, network := range []string{"ws", "httpupgrade"} {
		row, draft := importOne(t, "vless://"+testUUID+"@example.org:443?security=tls&type="+network+"&path=%2Fws%3Fa%3D1%26ed%3D2048")
		if dig(row, "transport", "path") != "/ws?a=1" {
			t.Error(network, draft)
		}
		ws := network == "ws"
		if size := dig(row, "transport", "max_early_data"); ws != (size == float64(2048)) || ws != (dig(row, "transport", "early_data_header_name") == "Sec-WebSocket-Protocol") {
			t.Error(network, draft)
		}
		link, err := exportSingLinks(draft)
		if err != nil || ws != strings.Contains(link, "ed%3D2048") {
			t.Error(link, err)
		}
	}
}

func TestSingImportHysteria1(t *testing.T) {
	row, draft := importOne(t, "hysteria://h.example:443?protocol=udp&auth=p%40w&peer=sni.example&upmbps=10&downmbps=20&alpn=h3&obfs=xplus&obfsParam=x#name")
	if row["auth_str"] != "p@w" || row["obfs"] != "x" || dig(row, "tls", "server_name") != "sni.example" {
		t.Fatal(draft)
	}
	link, err := exportSingLinks(draft)
	if err != nil {
		t.Fatal(err)
	}
	if want := "hysteria://h.example:443?alpn=h3&auth=p%40w&downmbps=20&obfs=xplus&obfsParam=x&peer=sni.example&upmbps=10#import-1"; link != want {
		t.Fatal(link)
	}
	// the form this panel made before
	if row, draft = importOne(t, "hysteria://pw@h.example:443?sni=sni.example&upmbps=10&downmbps=20&obfs=x&security=tls"); row["auth_str"] != "pw" || row["obfs"] != "x" || dig(row, "tls", "server_name") != "sni.example" {
		t.Fatal(draft)
	}
	for _, bad := range []string{"hysteria://h.example:443?upmbps=10&downmbps=20", "hysteria://h.example:443?protocol=faketcp&auth=a&upmbps=10&downmbps=20", "hysteria://h.example:443?auth=a&upmbps=10&downmbps=20&obfs=xplus"} {
		if draft, err := importSingOutbounds(bad); err == nil {
			t.Error("accepted", bad, draft)
		}
	}
}

func TestSingImportHysteria2Auth(t *testing.T) {
	if row, draft := importOne(t, "hysteria2://a:b@example.org:443"); row["password"] != "a:b" {
		t.Fatal(draft)
	}
}

func TestSingImportTCPHeader(t *testing.T) {
	const base = "vless://" + testUUID + "@example.org:443?security=none&type="
	vmess := func(network, header string) string {
		return buildVmessLink(map[string]any{"add": "example.org", "port": "443", "id": testUUID, "net": network, "type": header})
	}
	for _, bad := range []string{base + "tcp&headerType=http&host=x.example&path=%2F", base + "&headerType=http", vmess("tcp", "http")} {
		if draft, err := importSingOutbounds(bad); err == nil {
			t.Error("lost the header", draft)
		}
	}
	for _, good := range []string{base + "tcp&headerType=none", vmess("tcp", "none"), vmess("grpc", "gun")} {
		importOne(t, good)
	}
}
