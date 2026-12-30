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
	if _, _, err := s.autoRenewClients(db, time.UTC); err != nil {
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
	if _, count, err := s.autoRenewClients(db, time.UTC); err != nil || count != 0 {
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

func TestCalendarRenewal(t *testing.T) {
	at := func(y int, m time.Month, d int) int64 { return time.Date(y, m, d, 0, 0, 0, 0, time.UTC).UnixMilli() }
	for _, tc := range []struct {
		name      string
		traffic   xray.ClientTraffic
		now, want int64
		renewals  int
	}{
		{"31st clamps", xray.ClientTraffic{ResetDay: 31, ExpiryTime: at(2027, 1, 31)}, at(2027, 2, 1), at(2027, 2, 28), 1},
		{"31st comes back", xray.ClientTraffic{ResetDay: 31, ExpiryTime: at(2027, 2, 28)}, at(2027, 3, 1), at(2027, 3, 31), 1},
		{"over new year", xray.ClientTraffic{ResetDay: 5, ExpiryTime: at(2026, 12, 5)}, at(2026, 12, 6), at(2027, 1, 5), 1},
		{"last second", xray.ClientTraffic{ResetDay: 1, ExpiryTime: at(2027, 2, 1) - 1000}, at(2027, 2, 1) + 1, at(2027, 3, 1), 1},
		{"monday", xray.ClientTraffic{ResetWeekday: 1, ExpiryTime: at(2027, 1, 6)}, at(2027, 1, 13), at(2027, 1, 18), 2},
		{"at cutoff", xray.ClientTraffic{Reset: 1, ExpiryTime: at(2027, 1, 1)}, at(2027, 1, 1), at(2027, 1, 2), 1},
		{"catch up to cutoff", xray.ClientTraffic{Reset: 1, ExpiryTime: at(2027, 1, 1)}, at(2027, 1, 2), at(2027, 1, 3), 2},
		{"nothing set", xray.ClientTraffic{ExpiryTime: at(2027, 1, 1)}, at(2027, 2, 1), at(2027, 1, 1), 0},
	} {
		got, renewals := catchUpRenewal(&tc.traffic, tc.now, time.UTC)
		if got != tc.want || renewals != tc.renewals {
			t.Error(tc.name, time.UnixMilli(got).UTC(), renewals)
		}
	}
}
