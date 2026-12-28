package service

import (
	"path/filepath"
	"testing"

	"github.com/mhsanaei/3x-ui/v2/database"
	"github.com/mhsanaei/3x-ui/v2/database/model"
	"github.com/mhsanaei/3x-ui/v2/xray"
)

func TestPeriodicResetCanKeepClientUsage(t *testing.T) {
	if err := database.InitDB(filepath.Join(t.TempDir(), "x.db")); err != nil {
		t.Fatal(err)
	}
	defer database.CloseDB()
	db := database.GetDB()
	inbound := model.Inbound{Tag: "p", Port: 5000, TrafficReset: "daily", Settings: `{"clients":[]}`}
	if err := db.Create(&inbound).Error; err != nil {
		t.Fatal(err)
	}
	if err := db.Create(&xray.ClientTraffic{InboundId: inbound.Id, Email: "a", Up: 7, Enable: true}).Error; err != nil {
		t.Fatal(err)
	}
	up := func() (n int64) {
		db.Model(xray.ClientTraffic{}).Where("email = ?", "a").Select("up").Scan(&n)
		return
	}
	keep := model.Setting{Key: "periodicResetKeepUsage", Value: "true"}
	db.Create(&keep)
	s := &InboundService{}
	if err := s.ResetPeriodicClientTraffics(inbound.Id); err != nil || up() != 7 {
		t.Fatal("usage not kept", up(), err)
	}
	got, err := s.GetInbound(inbound.Id)
	if err != nil || got.LastTrafficResetTime == 0 {
		t.Fatal("reset time not stamped", err)
	}
	// kept usage never comes back, so a used-up client of a periodic inbound counts as depleted
	var depleted int64
	db.Model(xray.ClientTraffic{}).Where("inbound_id > ?"+depletedKeptUsageClause, -1, 1).Count(&depleted)
	if depleted != 0 {
		t.Fatal("client with quota left counted as depleted")
	}
	db.Model(xray.ClientTraffic{}).Where("email = ?", "a").Update("total", 5)
	db.Model(xray.ClientTraffic{}).Where("inbound_id > ?"+depletedKeptUsageClause, -1, 1).Count(&depleted)
	if depleted != 1 {
		t.Fatal("used-up client not counted", depleted)
	}
	db.Delete(&keep)
	if err := s.ResetPeriodicClientTraffics(inbound.Id); err != nil || up() != 0 {
		t.Fatal("usage not reset", up(), err)
	}
}

func TestPeriodicResetKeepsUsagePerInbound(t *testing.T) {
	if err := database.InitDB(filepath.Join(t.TempDir(), "x.db")); err != nil {
		t.Fatal(err)
	}
	defer database.CloseDB()
	db := database.GetDB()
	db.Create(&model.Inbound{Tag: "p", Port: 5000, TrafficReset: "daily", KeepClientUsage: true, Settings: `{"clients":[]}`})
	db.Create(&xray.ClientTraffic{InboundId: 1, Email: "a", Up: 7, Total: 5, Enable: true})
	s := &InboundService{}
	if err := s.ResetPeriodicClientTraffics(1); err != nil {
		t.Fatal(err)
	}
	var up, depleted int64
	db.Model(xray.ClientTraffic{}).Where("email = ?", "a").Select("up").Scan(&up)
	db.Model(xray.ClientTraffic{}).Where("inbound_id > ?"+depletedClause, -1, 1).Count(&depleted)
	if up != 7 || depleted != 1 {
		t.Fatal(up, depleted)
	}
}
