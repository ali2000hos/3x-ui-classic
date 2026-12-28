package service

import (
	"github.com/mhsanaei/3x-ui/v2/database/model"
	"github.com/mhsanaei/3x-ui/v2/tuic"
	"strings"
	"testing"
)

func TestTUICRelayConfiguration(t *testing.T) {
	in := model.Inbound{Id: 2, Tag: "tuic-test", Protocol: model.TUIC, Port: 443, Settings: `{"certificate":"cert.pem","private_key":"key.pem","clients":[{"email":"enabled","id":"bd01b06a-f7ce-4a43-8734-ad4c43c442f1","password":"one-secret"},{"email":"disabled","id":"bd01b06a-f7ce-4a43-8734-ad4c43c442f2","password":"two-secret","enable":false}]}`}
	if err := checkTUIC(in.Settings); err != nil {
		t.Fatal(err)
	}
	if err := checkTUIC(strings.Replace(in.Settings, "one-secret", "", 1)); err == nil {
		t.Fatal("empty password accepted")
	}
	cfg, err := generatedInbound(in)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Protocol != "trojan" || string(cfg.Listen) != `"127.0.0.1"` || cfg.Port != tuic.RelayPortForInbound(in.Id) || cfg.Tag != in.Tag {
		t.Fatal("wrong relay")
	}
	settings := string(cfg.Settings)
	if !strings.Contains(settings, tuic.RelayPassword("enabled")) || strings.Contains(settings, "disabled") || strings.Contains(settings, "one-secret") {
		t.Fatal("wrong relay clients")
	}
}
