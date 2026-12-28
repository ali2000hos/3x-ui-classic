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
		{UserId: 1, Tag: "a", Protocol: model.VLESS, Port: 1, Remark: "r", Settings: `{"clients":[{"id":"secret-id","email":"u","comment":"c"}],"decryption":"secret-key"}`},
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
	if len(options) != 2 || strings.Contains(string(data), "secret") || !strings.Contains(string(data), `"clients":[{"email":"u","comment":"c"}]`) {
		t.Error(string(data))
	}
}
