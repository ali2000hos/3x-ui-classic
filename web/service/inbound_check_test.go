package service

import (
	"crypto/rand"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mhsanaei/3x-ui/v2/database"
	"github.com/mhsanaei/3x-ui/v2/database/model"
)

func TestInboundLoads(t *testing.T) {
	// a stand-in core that refuses any config mentioning "broken"
	binary := filepath.Join(t.TempDir(), "xray")
	script := "#!/bin/sh\nif grep -q broken \"$4\"; then exit 23; fi\n"
	if err := os.WriteFile(binary, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	good := &model.Inbound{Tag: "a", Protocol: "vless", Settings: `{"clients":[]}`}
	bad := &model.Inbound{Tag: "broken", Protocol: "vless", Settings: `{"clients":[]}`}
	if err := inboundLoads(binary, `{}`, nil, good); err != nil {
		t.Error(err)
	}
	if inboundLoads(binary, `{}`, nil, bad) == nil || inboundLoads(binary, `{}`, good, bad) == nil {
		t.Error("a refused inbound was accepted")
	}
	if err := inboundLoads(binary, `{}`, bad, bad); err != nil {
		t.Error("an inbound refused before must stay editable:", err)
	}
	if err := inboundLoads(binary, `{"log":{"loglevel":"broken"}}`, nil, good); err != nil {
		t.Error("the template's fault was blamed on the inbound:", err)
	}
}

func TestInboundKeepsItsEngine(t *testing.T) {
	const refused = "create a separate inbound to change engine"
	if err := database.InitDB(filepath.Join(t.TempDir(), "engine.db")); err != nil {
		t.Fatal(err)
	}
	defer database.CloseDB()
	outside := []model.Protocol{model.SingBox, model.Mieru, model.TrustTunnel, model.TUIC, model.MTProto, model.AmneziaWG}
	inXray := []model.Protocol{model.VMESS, model.VLESS, model.Tunnel, model.HTTP, model.Trojan, model.Shadowsocks, model.Mixed, model.WireGuard, model.Hysteria, model.Hysteria2, model.MASQUE}
	for _, from := range append(inXray, outside...) {
		for _, to := range outside {
			if from == to {
				continue
			}
			for _, pair := range [][2]model.Protocol{{from, to}, {to, from}} {
				err := checkInboundLoads(&model.Inbound{Protocol: pair[0], Settings: "{}"}, &model.Inbound{Protocol: pair[1], Settings: "{}"})
				if err == nil || !strings.Contains(err.Error(), refused) {
					t.Errorf("%s became %s: %v", pair[0], pair[1], err)
				}
			}
		}
	}

	// the same through the call the API makes
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	ln.Close()
	row := &model.Inbound{Enable: true, Port: 18443, Protocol: model.VLESS, Tag: "inbound-18443", Settings: `{"clients":[]}`}
	if err := database.GetDB().Create(row).Error; err != nil {
		t.Fatal(err)
	}
	edit := *row
	edit.Port, edit.Protocol = port, model.TrustTunnel
	edit.Settings = trustServiceSettings(t, trustConfig{Hostname: "vpn.example.test", Address: "127.0.0.1:23456", Protocol: "http2", MetricsPort: 23457, Clients: []model.Client{{Email: "a", Password: rand.Text(), Enable: true}}})
	if _, _, err := (&InboundService{}).UpdateInbound(&edit); err == nil || !strings.Contains(err.Error(), refused) {
		t.Error("a VLESS inbound became TrustTunnel:", err)
	}
	var kept model.Inbound
	if database.GetDB().First(&kept, row.Id); kept.Protocol != model.VLESS || kept.Port != 18443 {
		t.Error("the refused edit was saved")
	}
}
