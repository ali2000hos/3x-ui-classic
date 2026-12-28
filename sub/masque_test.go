package sub

import (
	"encoding/json"
	"net/url"
	"strings"
	"testing"

	"github.com/mhsanaei/3x-ui/v2/database/model"
	"github.com/xtls/xray-core/infra/conf"
)

func TestMasqueLinkAndClient(t *testing.T) {
	in := model.Inbound{Protocol: model.MASQUE, Port: 443, Listen: "2001:db8::1", Settings: `{"clients":[{"email":"a","password":"b"}]}`, StreamSettings: `{"network":"masque","security":"tls","tlsSettings":{"alpn":["h2"],"serverName":"example.test"},"masqueSettings":{"path":"/ip"}}`}
	s := SubService{remarkModel: "-ie"}
	link := s.getLink(&in, "a")
	u, err := url.Parse(link)
	if err != nil {
		t.Fatal(err)
	}
	if u.Host != "[2001:db8::1]:443" || u.User != nil || u.Query().Get("alpn") != "h2" || u.Query().Get("path") != "/ip" || u.Query().Get("headers") != `{"Authorization":"Basic YTpi"}` || strings.Contains(link, "Basic+") {
		t.Fatalf("invalid link %q", link)
	}
	if s.getLink(&in, "missing") != "" {
		t.Fatal("unexpected missing client link")
	}
	in.Listen = "example.test"
	stream := unmarshalStreamSettings(in.StreamSettings)
	raw := masqueOutbound(&in, stream, model.Client{Email: "a", Password: "b"})
	var client conf.OutboundDetourConfig
	if err := json.Unmarshal(raw, &client); err != nil {
		t.Fatal(err)
	}
	if _, err := client.Build(); err != nil {
		t.Fatal(err)
	}
}
