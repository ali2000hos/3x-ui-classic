package sharelink

import (
	"encoding/base64"
	"encoding/json"
	"net/url"
	"os"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/mhsanaei/3x-ui/v2/util/xraycompat"
	_ "github.com/xtls/xray-core/core" // as xray/api.go: without it Build panics on KCP
	"github.com/xtls/xray-core/infra/conf"
)

type linkCase struct {
	Link, Name string
	Outbound   map[string]any
}

func cases(t testing.TB) (list []linkCase) {
	raw, err := os.ReadFile("testdata/links.json")
	if err == nil {
		err = json.Unmarshal(raw, &list)
	}
	if err != nil {
		t.Fatal(err)
	}
	return list
}

// clean drops what the JavaScript forms write for an unset field and the core reads as
// unset: null, "", false, 0, and arrays and objects that are empty once cleaned.
func clean(value any) any {
	switch v := value.(type) {
	case map[string]any:
		out := map[string]any{}
		for key, item := range v {
			if item = clean(item); item != nil {
				out[key] = item
			}
		}
		if len(out) == 0 {
			return nil
		}
		return out
	case []any:
		if len(v) == 0 {
			return nil
		}
		out := make([]any, len(v))
		for i, item := range v {
			out[i] = clean(item)
		}
		return out
	case string:
		if v == "" {
			return nil
		}
	case bool:
		if !v {
			return nil
		}
	case float64:
		if v == 0 {
			return nil
		}
	}
	return value
}

// build is what xray.PrepareLive does with an outbound.
func build(out map[string]any) error {
	raw, err := json.Marshal([]any{out})
	if err != nil {
		return err
	}
	var list []conf.OutboundDetourConfig
	if err := json.Unmarshal(xraycompat.Outbounds(raw), &list); err != nil {
		return err
	}
	_, err = list[0].Build()
	return err
}

func TestLinks(t *testing.T) {
	list := cases(t)
	if len(list) < 40 {
		t.Fatal("too few cases:", len(list))
	}
	for i, c := range list {
		out, name, err := Outbound(c.Link)
		if err != nil {
			t.Errorf("case %d %.60s: %v", i, c.Link, err)
			continue
		}
		if got, want := clean(out), clean(c.Outbound); !reflect.DeepEqual(got, want) {
			g, _ := json.Marshal(got)
			w, _ := json.Marshal(want)
			t.Errorf("case %d %.60s\n got %s\nwant %s", i, c.Link, g, w)
		}
		if name != c.Name {
			t.Errorf("case %d: name %q, want %q", i, name, c.Name)
		}
		if err := build(out); err != nil {
			t.Errorf("case %d %.60s: the core refuses it: %v", i, c.Link, err)
		}
	}
}

// What the panel writes and the JavaScript loses.
func TestKeptFromThePanel(t *testing.T) {
	vmess := "vmess://" + base64.StdEncoding.EncodeToString([]byte(`{"add":"h.example","port":443,"id":"x","net":"tcp","tls":"tls",
		"ech":"cloudflare-ech.com+https://dns.example.com/dns-query","cs":"TLS_AES_128_GCM_SHA256","fp":"unsafe"}`))
	for _, link := range []string{vmess,
		"vless://x@h.example:443?type=raw&headerType=http&path=%2Fa&security=tls&cs=TLS_AES_128_GCM_SHA256&fp=unsafe&ech=cloudflare-ech.com%2Bhttps%3A%2F%2Fdns.example.com%2Fdns-query#a://b:1",
	} {
		out, _, err := Outbound(link)
		if err != nil {
			t.Fatal(err)
		}
		tls := out["streamSettings"].(map[string]any)["tlsSettings"].(map[string]any)
		if tls["cipherSuites"] != "TLS_AES_128_GCM_SHA256" || tls["echConfigList"] == "" {
			t.Error("lost TLS settings:", tls)
		}
		if err := build(out); err != nil {
			t.Error(err)
		}
	}
}

func vm(body string) string { return "vmess://" + base64.StdEncoding.EncodeToString([]byte(body)) }

var broken = []string{
	"", "://", "vless://", "nonsense", "wireguard://key@h.example:51820", "tuic://a:b@h.example:443", "vpn://AAAA",
	"vless://h.example:443", "vless://id@:443", "vless://id@h.example", "vless://id@h.example:0",
	"vless://id@h.example:65536", "vless://id@h.example:-1", "vless://id@h ost:443", "vless://id@[::1:443",
	"vless://id@[nonsense]:443", "vless://id@2001:db8::1:443", "vless://@h.example:443", "vless://id@h.example:443\x00",
	"vless://id@h.example:443#a%00b", "vless://id@h.example:443?type=ws&path=%2F%0d%0a", "vless://id%0a@h.example:443",
	"vless://id@h.example:443?type=quic", "vless://id@h.example:443?security=xtls", "vless://id@h.example:443?security=reality",
	"vless://id@h.example:443?headerType=srtp", "ss://", "ss://!!!@h.example:1", "ss://YWJj@h.example:1", "ss://bm9wZQ",
	"ss://YWVzLTEyOC1nY206cHc@h.example:1?plugin=obfs-local", "vmess://", "vmess://%%%", vm("null"), vm("[1]"), vm("{"),
	vm(`{"add":"h.example","port":443}`), vm(`{"add":"","port":443,"id":"x"}`), vm(`{"add":"h","port":1.5,"id":"x"}`),
	vm(`{"add":{},"port":[],"id":7}`), vm(`{"add":"h","port":1,"id":"x","tls":"reality"}`),
	vm(`{"add":"h","port":1,"id":"x","net":"xhttp","downloadSettings":{"address":"a b"}}`),
	vm(`{"add":"h","port":1,"id":"x","net":"xhttp","downloadSettings":{"address":"d","port":70000}}`),
	"trojan://pw@h.example:443?type=xhttp&extra=%7B%22downloadSettings%22%3A%7B%22address%22%3A%22d%22%2C%22security%22%3A%22tls%22%2C%22tlsSettings%22%3A%7B%22certificates%22%3A%5B%7B%7D%5D%7D%7D%7D",
	"hysteria://h.example:443?auth=a", "hysteria2://pw@h.example:443,5000-6000", "hy2://pw@h.example:443?obfs=other&obfs-password=x",
	"hy2://pw@h.example:443?obfs=salamander", "socks://h.example:1080/page", "http://example.com/page?x=1", "http://example.com",
	"masque://u@h.example", "masque://u:p@h.example", "masque://h.example?headers=1", "masque://h.example:0",
	"vless://id@h.example:443#" + strings.Repeat("a", maxLink),
}

// Odd but harmless: they must only not panic.
var odd = []string{
	"vless://id@h.example:443?type=xhttp&extra=%22abc%22&fm=%5B%5D",
	"vless://id@h.example:443?fm=%7B%22tcp%22%3A%5Bnull%5D%2C%22udp%22%3A1%7D",
	"vless://id@h.example:443?type=xhttp&extra=%7B%22downloadSettings%22%3A%7B%22address%22%3A%22d%22%2C%22xhttpSettings%22%3A1%7D%2C%22xmux%22%3A%5B%5D%7D",
	"hy2://%@h.example:443?udphopPort=1&udphopInterval=x&maxIdleTimeout=&%=%#%",
}

func fm(mask string) string { return "vless://id@h.example:443?fm=" + url.QueryEscape(mask) }

func extra(settings string) string {
	return "vless://id@h.example:443?type=xhttp&extra=" + url.QueryEscape(settings)
}

// The core loads these and then crashes, hangs, eats the memory or reads local files.
var hostile = []string{
	extra(`{"xPaddingBytes":"1-2147483647"}`), extra(`{"xPaddingBytes":-1}`), extra(`{"scMaxEachPostBytes":"-5"}`), extra(`{"uplinkChunkSize":9e18}`),
	extra(`{"downloadSettings":{"address":"d","xhttpSettings":{"scMaxEachPostBytes":"0-4294967295"}}}`),
	extra(`{"downloadSettings":{"address":"d","finalmask":{"udp":[{"type":"realm"}]}}}`),
	extra(`{"downloadSettings":{"address":"d","security":"tls","tlsSettings":{"MasterKeyLog":"/tmp/k"}}}`),
	extra(`{"downloadSettings":{"address":"d","security":"tls","tlsSettings":{"serverName":"env:HOME"}}}`),
	"vless://id@h.example:443?type=ws&host=env:HOME", "vless://id@h.example:443?type=tcp&headerType=http&path=/" + strings.Repeat("a", 5000),
	"vless://id@h.example:443?security=reality&pbk=k&spx=" + url.QueryEscape("/%zz"),
	"vless://id@h.example:443?security=reality&pbk=k&spx=" + url.QueryEscape("/?p=1-9000000000"),
	"vless://id@h.example:443?type=kcp&mtu=2000000000", "hy2://pw@h.example:443?maxStreamReceiveWindow=9000000000000000000",
	fm(`{"udp":[{"type":"noise","settings":{"Script":"x"}}]}`), fm(`{"udp":[{"type":"noise","settings":{"noise":[{"type":"array","rand":"1-2147483647"}]}}]}`),
	fm(`{"tcp":[{"type":"fragment","settings":{"lengths":["5",-1]}}]}`),
	fm(`{"udp":[{"type":"udphop","settings":{"mode":"intervalRemote","remotePorts":4294967295}}]}`),
	fm(`{"udp":[{"type":"udphop","settings":{"mode":"intervalRemote","remotePorts":"1-65535,1-65535"}}]}`),
	fm(`{"udp":[{"type":"udphop","settings":{"mode":"intervalRemote","REMOTEPORTS":"env:PORT"}}]}`),
	fm(`{"udp":[{"type":"turn"}]}`), fm(`{"udp":[{"type":"salamander","Type":"realm"}]}`), fm(`{"udp":[{"type":"xdns"}]}`), fm(`{"tcp":[{"type":"filter"}]}`),
	fm(`{"tcp":[` + strings.Repeat(`{"type":"fragment"},`, 3) + `{"type":"fragment"}]}`), fm(`{"tcp":[{"type":"sudoku"}]}`),
	fm(`{"tcp":[{"type":"header-custom","settings":{"clients":[[` + strings.Repeat(`{"type":"array","rand":8000},`, 400) + `{}]]}}]}`),
	fm(`{"tcp":[{"type":"header-custom","settings":{"clients":[[{"transform":{"op":"pad","args":[{"u64":4000000000000}]}}]]}}]}`),
	fm(`{"udp":[{"type":"salamander","settings":{"password":"p"}},{"type":"mkcp-legacy","settings":{"value":"pw"}}]}`),
	fm(`{"udp":[{"type":"header-wechat"},{"type":"mkcp-original"}]}`), fm(`{"udp":[{"type":"mkcp-legacy","settings":{"HEADER":"dns"}}]}`),
	fm(`{"udp":[{"type":"noise"},{"type":"salamander","settings":{"password":"p","packetSize":"1-2048"}}]}`),
	fm(`{"udp":[{"type":"noise","settings":{"noise":[{"type":"str","packet":"a","delay":2147483647}]}}]}`),
	"vless://id@h.example:443?security=reality&pbk=k&fp=HelloChrome_100_PSK", "vless://id@h.example:80?type=xhttp&host=%C3%A9.xn---",
	"vless://id@h.example:443?security=tls&ech=a.example%2Bh2c%3A%2F%2F1.1.1.1%2F",
	"vless://id@h.example:443?encryption=mlkem768x25519plus.native.1rtt.100-111-1111.100-1-99999999999.key",
	extra(`{"h2Params":{"MaxReceiveBufferPerStream":2147483647}}`), extra(`{"scMinPostsIntervalMs":"1-2147483647"}`), fm(`{"tcp":[{"type":"salamander"}]}`), fm(`{"quicParams":{"maxStreamReceiveWindow":9000000000000000000}}`),
}

// What the core would take from a name or a place the panel does not know is left out.
func TestUnknownSettingsAreDropped(t *testing.T) {
	for _, link := range []string{
		extra(`{"downloadSettings":{"address":"d","method":"grpc","sockopt":{"dialerProxy":"a"},"xhttpSettings":{"sessionIDTable":"hex","sessionIDLength":"1-2147483647","extra":{"path":"/x"},"XPADDINGBYTES":-1,"downloadSettings":{"address":"127.0.0.1"}}}}`),
		extra(`{"SessionIDLength":"1-2147483647","DOWNLOADSETTINGS":{"address":"127.0.0.1","sockopt":{}},"XPADDINGBYTES":-1}`),
		vm(`{"add":"h","port":1,"id":"x","net":"xhttp","DownloadSettings":{"tlsSettings":{"MasterKeyLog":"/tmp/k"}},"XPaddingBytes":-1,"SESSIONIDLENGTH":"1-2147483647"}`),
	} {
		out, _, err := Outbound(link)
		if err != nil {
			t.Error(err)
			continue
		}
		raw, _ := json.Marshal(out)
		for _, bad := range []string{"grpc\"", "2147483647", "127.0.0.1", "XPADDINGBYTES", "XPaddingBytes", "/tmp/k", "sockopt", `"extra"`} {
			if strings.Contains(string(raw), bad) {
				t.Errorf("%s is left in %s", bad, raw)
			}
		}
	}
}

// What the core reads there too must not get lost.
func TestExtraOfDownload(t *testing.T) {
	out, _, err := Outbound(extra(`{"downloadSettings":{"address":"d","xhttpSettings":{"path":"/down","extra":{"path":"/no","headers":{"X-Token":"abc"}}}}}`))
	if err != nil {
		t.Fatal(err)
	}
	if raw, _ := json.Marshal(out); !strings.Contains(string(raw), `"X-Token":"abc"`) || !strings.Contains(string(raw), `"/down"`) || strings.Contains(string(raw), "/no") {
		t.Error(string(raw))
	}
}

func TestGoodMasks(t *testing.T) {
	for _, link := range []string{fm(`{"udp":[{"type":"udphop","settings":{"mode":"intervalRemote","remotePorts":"5000-6000, 7000"}}]}`),
		fm(`{"udp":[{"type":"udphop","settings":{"mode":"intervalRemote","remotePorts":443}}]}`), fm(`{"udp":[{"type":"xicmp","settings":{"ips":["1.2.3.4"]}}]}`),
		fm(`{"udp":[{"type":"salamander","settings":{"password":"p","packetSize":"512-1200"}},{"type":"udphop","settings":{"mode":"intervalLocal","remotePorts":""}}]}`),
		fm(`{"udp":[{"type":"udphop","settings":{"mode":"intervalLocal","remotePorts":"5000-6000,"}}]}`),
		"vless://id@h.example:443?type=kcp&fm=" + url.QueryEscape(`{"udp":[{"type":"mkcp-aes128gcm","settings":{"password":"p"}},{"type":"header-wechat"}]}`),
		"vless://id@h.example:443?type=kcp&fm=" + url.QueryEscape(`{"udp":[{"type":"mkcp-legacy","settings":{"value":"p"}},{"type":"mkcp-legacy","settings":{"header":"dns","value":"a.example"}}]}`),
		"vless://id@h.example:443?security=reality&pbk=jNXHt1yRo0vDuchQlIP6Z0ZvjT3KtzVI-T4E7RoLJS0&fp=chrome&sni=a.example&spx=" + url.QueryEscape("/?p=home&i=10000-20000"),
	} {
		out, _, err := Outbound(link)
		if err == nil {
			err = build(out)
		}
		if err != nil {
			t.Error(link, err)
		}
	}
}

func TestBroken(t *testing.T) {
	for _, link := range slices.Concat(broken, hostile) {
		if out, _, err := Outbound(link); err == nil {
			t.Errorf("accepted %.80q: %v", link, out)
		}
	}
}

func FuzzOutbound(f *testing.F) {
	for _, link := range append(slices.Concat(broken, hostile, odd), func() (links []string) {
		for _, c := range cases(f) {
			links = append(links, c.Link)
		}
		return links
	}()...) {
		f.Add(link)
	}
	f.Fuzz(func(t *testing.T, link string) {
		out, name, err := Outbound(link)
		if err == nil && (out["protocol"] == nil || len(name) > maxName || hasControl(name)) {
			t.Errorf("bad result for %q", link)
		}
	})
}
