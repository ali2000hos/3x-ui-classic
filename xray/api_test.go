package xray

import (
	"encoding/json"
	"testing"

	"github.com/xtls/xray-core/infra/conf"
)

func TestShadowsocksAccount(t *testing.T) {
	for cipher, want := range map[string]string{
		"2022-blake3-aes-256-gcm": "xray.proxy.shadowsocks_2022.Account",
		"chacha20-ietf-poly1305":  "xray.proxy.shadowsocks.Account",
		"aes-128-gcm":             "xray.proxy.shadowsocks.Account",
		"none":                    "",
		"":                        "",
	} {
		msg, err := shadowsocksAccount(cipher, "pw")
		got := ""
		if err == nil {
			got = msg.Type
		}
		if got != want {
			t.Errorf("%q: got %q, want %q", cipher, got, want)
		}
	}
}

// Hot-adding an inbound builds its config in the panel process.
func TestKcpStreamBuilds(t *testing.T) {
	stream := new(conf.StreamConfig)
	if err := json.Unmarshal([]byte(`{"network":"kcp","kcpSettings":{"mtu":1350}}`), stream); err != nil {
		t.Fatal(err)
	}
	if _, err := stream.Build(); err != nil {
		t.Fatal(err)
	}
}
