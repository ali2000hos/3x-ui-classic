package service

import (
	"path/filepath"
	"testing"
	"time"

	"github.com/mhsanaei/3x-ui/v2/database"
	"github.com/mhsanaei/3x-ui/v2/database/model"
	"github.com/mhsanaei/3x-ui/v2/xray"
)

func TestMonthlyResetDue(t *testing.T) {
	for _, tc := range []struct {
		day  int
		date string
		due  bool
	}{
		{0, "2027-01-01", true}, {1, "2027-01-02", false}, {15, "2027-01-15", true},
		{31, "2027-02-28", true}, {31, "2028-02-28", false}, {31, "2028-02-29", true}, {30, "2027-01-31", false},
	} {
		now, _ := time.Parse(time.DateOnly, tc.date)
		if MonthlyResetDue(tc.day, now) != tc.due {
			t.Error(tc.day, tc.date)
		}
	}
}

func TestResetClientsOnOwnCycle(t *testing.T) {
	if err := database.InitDB(filepath.Join(t.TempDir(), "x.db")); err != nil {
		t.Fatal(err)
	}
	defer database.CloseDB()
	db := database.GetDB()
	db.Create(&model.Inbound{Tag: "x", Port: 1000, Settings: `{"clients":[{"email":"used","enable":false},{"email":"off","enable":false},{"email":"other","enable":true}]}`})
	db.Create(&xray.ClientTraffic{InboundId: 1, Email: "used", TrafficReset: "daily", Total: 5, Up: 9})
	db.Create(&xray.ClientTraffic{InboundId: 1, Email: "off", TrafficReset: "daily", Total: 50, Up: 9})
	db.Create(&xray.ClientTraffic{InboundId: 1, Email: "other", Enable: true, Up: 9})
	var depleted int64
	db.Model(xray.ClientTraffic{}).Where("inbound_id > ?"+depletedClause, -1, 1).Count(&depleted)
	if depleted != 0 {
		t.Error("a quota that comes back counts as depleted")
	}
	s := &InboundService{}
	if n, err := s.ResetClientsOnOwnCycle("daily", time.Now()); err != nil || n != 1 {
		t.Fatal(n, err)
	}
	rows := map[string]xray.ClientTraffic{}
	var list []xray.ClientTraffic
	db.Find(&list)
	for _, r := range list {
		rows[r.Email] = r
	}
	if r := rows["used"]; !r.Enable || r.Up != 0 {
		t.Error("used:", r)
	}
	if rows["off"].Up != 9 || rows["off"].Enable || rows["other"].Up != 9 {
		t.Error("touched:", rows)
	}
	var inbound model.Inbound
	db.First(&inbound, 1)
	clients, _ := s.GetClients(&inbound)
	if !clients[0].Enable || clients[1].Enable {
		t.Error("settings:", inbound.Settings)
	}
}
