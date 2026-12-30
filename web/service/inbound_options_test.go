package service

import (
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mhsanaei/3x-ui/v2/database"
	"github.com/mhsanaei/3x-ui/v2/database/model"
)

func TestInboundOptionsCarryNoSecrets(t *testing.T) {
	if err := database.InitDB(filepath.Join(t.TempDir(), "x.db")); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { database.CloseDB() })
	for _, inbound := range []*model.Inbound{
		{UserId: 1, Tag: "a", Protocol: model.VLESS, Port: 1, Remark: "r", Settings: `{"clients":[{"id":"secret-id","email":"u","comment":"c"},{"id":"secret-2","email":"t","reverse":{"tag":"west"}}],"decryption":"secret-key"}`},
		{UserId: 1, Tag: "b", Port: 2, Settings: ``},
		{UserId: 2, Tag: "other", Port: 3, Settings: `{}`},
	} {
		if err := database.GetDB().Create(inbound).Error; err != nil {
			t.Fatal(err)
		}
	}
	options, err := (&InboundService{}).GetInboundOptions(1)
	if err != nil {
		t.Fatal(err)
	}
	data, _ := json.Marshal(options)
	if len(options) != 2 || strings.Contains(string(data), "secret") || !strings.Contains(string(data), `"clients":[{"email":"u","comment":"c"},{"email":"t","reverse":{"tag":"west"}}]`) || !strings.Contains(string(data), `"clients":[]`) { // the Reverse tab reads the list of every inbound
		t.Error(string(data))
	}
}

func TestInboundTagsAreRouted(t *testing.T) {
	if err := database.InitDB(filepath.Join(t.TempDir(), "x.db")); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { database.CloseDB() })
	for i, inbound := range []*model.Inbound{
		{Tag: "vless", Protocol: model.VLESS},
		{Tag: "mieru", Protocol: model.Mieru},
		{Tag: "trust", Protocol: model.TrustTunnel},
		{Tag: "box", Protocol: model.SingBox},
		{Tag: "telegram", Protocol: model.MTProto, Settings: `{}`},
		{Tag: "telegram-xray", Protocol: model.MTProto, Settings: `{"routeThroughXray":true,"routeXrayPort":5000}`},
		{Tag: "awg", Protocol: model.AmneziaWG, Settings: `{"server":{}}`},
		{Tag: "awg-kernel", Protocol: model.AmneziaWG, Settings: `{"server":{"kernelMode":true}}`},
	} {
		inbound.Port = i + 1
		if err := database.GetDB().Create(inbound).Error; err != nil {
			t.Fatal(err)
		}
	}
	got, err := (&InboundService{}).GetInboundTags()
	if err != nil || got != `["vless","telegram-xray","awg"]` {
		t.Error(got, err)
	}
}
