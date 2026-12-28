package sub

import (
	"strings"
	"testing"

	"github.com/mhsanaei/3x-ui/v2/database/model"
)

// No share link or Clash proxy for Shadowsocks+REALITY: neither can express it.
func TestShadowsocksRealityIsNotExported(t *testing.T) {
	inbound := &model.Inbound{Protocol: model.Shadowsocks, Port: 443, Listen: "example.com",
		Settings:       `{"method":"chacha20-ietf-poly1305","password":"p","clients":[{"email":"a","password":"p"}]}`,
		StreamSettings: `{"network":"tcp","security":"reality","tcpSettings":{},"externalProxy":[{"dest":"e.example","port":1,"forceTls":"none","remark":""}]}`}
	s := &SubService{remarkModel: "-ieo"}
	if link := s.genShadowsocksLink(inbound, "a"); link != "" {
		t.Fatal(link)
	}
	clash := &SubClashService{SubService: s}
	stream := unmarshalStreamSettings(inbound.StreamSettings)
	if proxy := clash.buildProxy(inbound, model.Client{Email: "a"}, stream, ""); proxy != nil {
		t.Fatal(proxy)
	}
	inbound.StreamSettings = strings.Replace(inbound.StreamSettings, "reality", "none", 1)
	if s.genShadowsocksLink(inbound, "a") == "" {
		t.Fatal("ordinary Shadowsocks lost its link")
	}
}
