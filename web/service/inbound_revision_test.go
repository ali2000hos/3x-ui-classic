package service

import (
	"github.com/mhsanaei/3x-ui/v2/database"
	"github.com/mhsanaei/3x-ui/v2/database/model"
	"path/filepath"
	"testing"
)

func TestInboundRevision(t *testing.T) {
	v := model.Inbound{Settings: `{"clients":[]}`, Enable: true}
	v.Revision = inboundRevision(v)
	v.Up = 2
	v.Down = 99
	v.AllTime = 500
	if v.Revision != inboundRevision(v) {
		t.Fatal("traffic invalidated edit")
	}
	v.Settings = `{"clients":[{"email":"new"}]}`
	if v.Revision == inboundRevision(v) {
		t.Fatal("concurrent addition was missed")
	}
}

func TestStaleFormAfterNewClient(t *testing.T) {
	if err := database.InitDB(filepath.Join(t.TempDir(), "edit.db")); err != nil {
		t.Fatal(err)
	}
	defer database.CloseDB()
	db := database.GetDB()
	row := &model.Inbound{Port: 18001, Protocol: "vless", Settings: `{"clients":[]}`, Tag: "form"}
	if err := db.Create(row).Error; err != nil {
		t.Fatal(err)
	}
	s := &InboundService{}
	edit, err := s.GetInbound(row.Id)
	if err != nil {
		t.Fatal(err)
	}
	added := `{"clients":[{"email":"new"}]}`
	if err := db.Model(row).Update("settings", added).Error; err != nil {
		t.Fatal(err)
	}
	if _, _, err = s.UpdateInbound(edit); err == nil {
		t.Fatal("old edit was accepted")
	}
	got, err := s.GetInbound(row.Id)
	if err != nil || got.Settings != added {
		t.Fatal("client lost", err)
	}
}
