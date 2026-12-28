package service

import (
	"path/filepath"
	"testing"
	"time"

	"github.com/mhsanaei/3x-ui/v2/database"
	"github.com/mhsanaei/3x-ui/v2/database/model"
	"github.com/mhsanaei/3x-ui/v2/logger"
	"github.com/mhsanaei/3x-ui/v2/xray"
	"github.com/op/go-logging"
)

func TestRenewalLimit(t *testing.T) {
	if err := database.InitDB(filepath.Join(t.TempDir(), "x.db")); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { database.CloseDB() })
	logger.InitLogger(logging.CRITICAL)
	db := database.GetDB()
	old := p
	p = nil
	t.Cleanup(func() { p = old })
	const day = int64(86400000)
	now := time.Now().UnixMilli()
	db.Create(&model.Inbound{Tag: "x", Port: 1000, Settings: `{"clients":[{"email":"last"},{"email":"short"}]}`})
	db.Create(&xray.ClientTraffic{InboundId: 1, Email: "last", Reset: 1, ResetMax: 2, ResetCount: 1, ExpiryTime: now - 1000, Up: 5})
	// three periods behind with one renewal allowed: it stays expired, usage untouched
	db.Create(&xray.ClientTraffic{InboundId: 1, Email: "short", Reset: 1, ResetMax: 1, ExpiryTime: now - 3*day, Up: 5})
	s := &InboundService{}
	if _, _, err := s.autoRenewClients(db); err != nil {
		t.Fatal(err)
	}
	get := func(email string) (row xray.ClientTraffic) {
		db.Where("email = ?", email).First(&row)
		return
	}
	if r := get("last"); r.ResetCount != 2 || r.Up != 0 || r.ExpiryTime != now-1000+day {
		t.Error("last:", r)
	}
	if r := get("short"); r.ResetCount != 1 || r.Up != 5 || r.ExpiryTime != now-2*day {
		t.Error("short:", r)
	}
	if _, count, err := s.autoRenewClients(db); err != nil || count != 0 {
		t.Error("renewed past the limit:", count, err)
	}
	if err := s.DelDepletedClients(-1); err != nil {
		t.Fatal(err)
	}
	var left []string
	db.Model(xray.ClientTraffic{}).Pluck("email", &left)
	if len(left) != 1 || left[0] != "last" {
		t.Error("only the used-up plan goes:", left)
	}
}
