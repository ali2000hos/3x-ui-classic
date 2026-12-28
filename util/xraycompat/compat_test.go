package xraycompat

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"

	"github.com/xtls/xray-core/infra/conf"
	_ "github.com/xtls/xray-core/main/distro/all"
)

const id = `"b831381d-6324-4d53-ad4f-8cda48b30811"`

// Every shape here comes from a 2.9 form, and the pinned core refuses it as is.
func TestOutboundsLoadAfterTranslation(t *testing.T) {
	tls := `,"streamSettings":{"network":"tcp","security":"tls","tlsSettings":{"serverName":"a.com"}}`
	for name, old := range map[string]string{
		"vmess":  `{"protocol":"vmess","settings":{"vnext":[{"address":"a.com","port":1,"users":[{"id":` + id + `}]}]},"mux":{"enabled":true,"concurrency":8,"xudpConcurrency":16,"xudpProxyUDP443":"reject"}}`,
		"vless":  `{"protocol":"vless","settings":{"vnext":[{"address":"a.com","port":1,"users":[{"id":` + id + `,"encryption":"none"}]}]}` + tls + `}`,
		"trojan": `{"protocol":"trojan","settings":{"servers":[{"address":"a.com","port":1,"password":"p"}]}` + tls + `}`,
		"ss":     `{"protocol":"shadowsocks","settings":{"servers":[{"address":"a.com","port":1,"password":"p","method":"chacha20-ietf-poly1305"}]}}`,
		"socks":  `{"protocol":"socks","settings":{"servers":[{"address":"a.com","port":1,"users":[{"user":"a","pass":"b"}]}]}}`,
		"http":   `{"protocol":"http","settings":{"servers":[{"address":"a.com","port":1,"users":[]}]}}`,
		"dns":    `{"protocol":"dns","settings":{"rules":[{"action":"reject","qtype":1}]}}`,
	} {
		out := Outbounds([]byte("[" + old + "]"))
		var list []conf.OutboundDetourConfig
		if err := json.Unmarshal(out, &list); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if _, err := list[0].Build(); err != nil {
			t.Errorf("%s: %v\n%s", name, err, out)
		}
	}
}

func TestStream(t *testing.T) {
	for old, want := range map[string]string{
		`{"finalmask":{"udp":[{"type":"header-dns","settings":{"domain":"a.com"}},{"type":"mkcp-aes128gcm","settings":{"password":"p"}},{"type":"header-wechat"}]}}`:                          `{"finalmask":{"udp":[{"type":"mkcp-legacy","settings":{"header":"dns","value":"a.com"}},{"type":"mkcp-legacy","settings":{"header":"","value":"p"}},{"type":"mkcp-legacy","settings":{"header":"wechat","value":""}}]}}`,
		`{"network":"xhttp","xhttpSettings":{"sessionPlacement":"cookie","sessionKey":"k","scMaxEachPostBytes":"0-100"},"finalmask":{"quicParams":{"congestion":"brutal","brutalUp":65537}}}`: `{"network":"xhttp","xhttpSettings":{"sessionIDPlacement":"cookie","sessionIDKey":"k","scMaxEachPostBytes":"1-100"},"finalmask":{"quicParams":{"congestion":"bbr"}}}`,
	} {
		var got, expected any
		json.Unmarshal(StreamJSON([]byte(old)), &got)
		json.Unmarshal([]byte(want), &expected)
		if !reflect.DeepEqual(got, expected) {
			t.Errorf("got %v, want %v", got, expected)
		}
	}
}

func TestUnchangedInputKeepsItsBytes(t *testing.T) {
	raw := []byte(`[ {"protocol":"freedom","settings":{}} ]`)
	if got := Outbounds(raw); string(got) != string(raw) {
		t.Errorf("rewritten: %s", got)
	}
}

func TestNumericQTypeZeroStaysARule(t *testing.T) {
	got := string(Outbounds([]byte(`[{"protocol":"dns","settings":{"rules":[{"action":"drop","qtype":0}]}}]`)))
	if !strings.Contains(got, `"qtype":"0"`) {
		t.Error(got)
	}
}

func TestInboundSettings(t *testing.T) {
	for _, c := range []struct{ protocol, in, want string }{
		{"tun", `{"mtu":[1400,1280]}`, `{"mtu":1400}`},
		{"vless", `{"clients":[{"id":"u","reverse":null}]}`, `{"clients":[{"id":"u"}]}`},
		{"tun", `{"mtu":1400}`, `{"mtu":1400}`},
		{"shadowsocks", `{"method":"2022-blake3-chacha20-poly1305","clients":[{}]}`, `{"method":"2022-blake3-chacha20-poly1305"}`},
		{"shadowsocks", `{"method":"2022-blake3-aes-128-gcm","clients":[{}]}`, `{"method":"2022-blake3-aes-128-gcm","clients":[{}]}`},
	} {
		if got := string(InboundSettingsJSON(c.protocol, []byte(c.in))); got != c.want {
			t.Errorf("%s %s: got %s", c.protocol, c.in, got)
		}
	}
}

func TestXDNSMasksLoad(t *testing.T) {
	for _, settings := range []string{`{"domains":["t.example.com"]}`, `{"resolvers":["t.example.com+udp://8.8.8.8:53"]}`, `{"resolvers":["8.8.8.8"]}`} {
		raw := `{"protocol":"freedom","streamSettings":{"network":"kcp","finalmask":{"udp":[{"type":"xdns","settings":` + settings + `}]}}}`
		var list []conf.OutboundDetourConfig
		if err := json.Unmarshal(Outbounds([]byte("["+raw+"]")), &list); err != nil {
			t.Fatal(settings, err)
		}
		if _, err := list[0].Build(); err != nil {
			t.Error(settings, err)
		}
	}
}

func TestTunnelSettingsUseCurrentNames(t *testing.T) {
	out := InboundSettingsJSON("tunnel", []byte(`{"address":"1.1.1.1","port":53,"network":"udp"}`))
	var got conf.DokodemoConfig
	if err := json.Unmarshal(out, &got); err != nil {
		t.Fatal(err)
	}
	if got.RewriteAddress == nil || got.RewritePort != 53 || got.AllowedNetwork == nil || got.Address != nil || got.Port != 0 || got.Network != nil {
		t.Errorf("%s", out)
	}
	if _, err := got.Build(); err != nil {
		t.Error(err)
	}
}
