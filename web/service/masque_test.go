package service

import (
	"encoding/json"
	"testing"

	"github.com/mhsanaei/3x-ui/v2/database/model"
	"github.com/xtls/xray-core/infra/conf"
)

func TestMasqueInbound(t *testing.T) {
	in := model.Inbound{Protocol: model.MASQUE, Port: 8443, Settings: `{"address":["10.14.0.1/24"],"clients":[{"id":"abc","email":"a","password":"b"}]}`, StreamSettings: `{"network":"masque","security":"tls","tlsSettings":{"alpn":["h3"]},"masqueSettings":{"path":"/ip"}}`, Sniffing: `{}`}
	if err := checkInboundSettings(model.MASQUE, "", in.Settings); err != nil {
		t.Fatal(err)
	}
	cfg, err := generatedInbound(in, true)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	var server conf.InboundDetourConfig
	if err := json.Unmarshal(raw, &server); err != nil {
		t.Fatal(err)
	}
	if _, err := server.Build(); err != nil {
		t.Fatal(err)
	}
	if err := checkInboundSettings(model.MASQUE, "", `{"clients":[{"email":"u:x","password":"b"}]}`); err == nil {
		t.Fatal("ambiguous Basic username")
	}
}
