package service

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/mhsanaei/3x-ui/v2/database"
	"github.com/mhsanaei/3x-ui/v2/database/model"
	"github.com/mhsanaei/3x-ui/v2/xray"
)

func TestInboundStorageSafety(t *testing.T) {
	if err := database.InitDB(filepath.Join(t.TempDir(), "x.db")); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { database.CloseDB() })
	db := database.GetDB()
	s := &InboundService{}

	// a posted id must not overwrite an existing inbound
	for port := 1001; port <= 1002; port++ {
		in := &model.Inbound{Id: 1, UserId: 1, Port: port, Protocol: model.VLESS, Tag: "in-" + string(rune(port)), Settings: `{"clients":[]}`}
		if _, _, err := s.AddInbound(in); err != nil {
			t.Fatal(err)
		}
	}
	var count int64
	db.Model(model.Inbound{}).Count(&count)
	if count != 2 {
		t.Fatal("inbounds:", count)
	}

	// a used-up client whose inbound resets traffic periodically is not "depleted"
	db.Model(model.Inbound{}).Where("id = 2").Update("traffic_reset", "monthly")
	db.Create(&xray.ClientTraffic{InboundId: 1, Email: "gone", Total: 1, Up: 2})
	db.Create(&xray.ClientTraffic{InboundId: 2, Email: "waits", Total: 1, Up: 2})
	var emails []string
	if err := db.Model(xray.ClientTraffic{}).Where("inbound_id > ?"+depletedClause, -1, 1000).
		Pluck("email", &emails).Error; err != nil {
		t.Fatal(err)
	}
	if len(emails) != 1 || emails[0] != "gone" {
		t.Error("depleted:", emails)
	}

	// resetting traffic switches a used-up client back on in the settings too
	db.Model(model.Inbound{}).Where("id = 2").Update("settings", `{"clients":[{"email":"waits","enable":false}]}`)
	db.Model(xray.ClientTraffic{}).Where("email = ?", "waits").Update("enable", false)
	if err := s.ResetAllClientTraffics(2); err != nil {
		t.Fatal(err)
	}
	var reset model.Inbound
	db.First(&reset, 2)
	if !strings.Contains(reset.Settings, `"enable": true`) {
		t.Error("settings after reset:", reset.Settings)
	}

	// the same for an inbound its own cap switched off, but not a hand-disabled one
	db.Model(model.Inbound{}).Where("id = 1").Updates(map[string]any{"enable": false, "total": 1, "up": 2})
	db.Model(model.Inbound{}).Where("id = 2").Updates(map[string]any{"enable": false, "total": 0})
	if err := s.ResetAllTraffics(); err != nil {
		t.Fatal(err)
	}
	var enabled []int
	db.Model(model.Inbound{}).Where("enable = ?", true).Pluck("id", &enabled)
	if len(enabled) != 1 || enabled[0] != 1 {
		t.Error("enabled after reset:", enabled)
	}
}
