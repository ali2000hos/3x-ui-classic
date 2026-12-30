package sharelink

import (
	"encoding/base64"
	"encoding/json"
	"os"
	"reflect"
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
	vm(`{"add":"h","port":1,"id":"x","net":"xhttp","extra":{"downloadSettings":{"address":"d","sockopt":{"dialerProxy":"a"}}}}`),
	vm(`{"add":"h","port":1,"id":"x","net":"xhttp","DownloadSettings":{"tlsSettings":{"MasterKeyLog":"/tmp/k"}}}`),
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

func TestBroken(t *testing.T) {
	for _, link := range broken {
		if out, _, err := Outbound(link); err == nil {
			t.Errorf("accepted %.80q: %v", link, out)
		}
	}
}

func FuzzOutbound(f *testing.F) {
	for _, link := range append(append(broken, odd...), func() (links []string) {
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
