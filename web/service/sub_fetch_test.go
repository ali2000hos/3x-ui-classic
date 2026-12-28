package service

import (
	"path/filepath"
	"testing"
	"time"

	"github.com/mhsanaei/3x-ui/v2/database"
	"github.com/mhsanaei/3x-ui/v2/database/model"
	"github.com/mhsanaei/3x-ui/v2/xray"
)

func TestRecordSubFetch(t *testing.T) {
	if err := database.InitDB(filepath.Join(t.TempDir(), "x.db")); err != nil {
		t.Fatal(err)
	}
	defer database.CloseDB()
	db := database.GetDB()
	db.Create(&model.Inbound{Tag: "x", Port: 1000, Settings: `{"clients":[{"email":"a","subId":"s"},{"email":"b","subId":"t"}]}`})
	db.Create(&xray.ClientTraffic{InboundId: 1, Email: "a"})
	db.Create(&xray.ClientTraffic{InboundId: 1, Email: "b"})
	at := func(email string) (n int64) {
		db.Model(xray.ClientTraffic{}).Where("email = ?", email).Select("last_sub_fetch").Scan(&n)
		return
	}
	s := &InboundService{}
	now := time.UnixMilli(10_000_000)
	if err := s.RecordSubFetch("s", now); err != nil || at("a") != 0 {
		t.Fatal("recorded while off", err)
	}
	db.Create(&model.Setting{Key: "subTrackLastFetch", Value: "true"})
	if err := s.RecordSubFetch("s", now); err != nil || at("a") != now.UnixMilli() || at("b") != 0 {
		t.Fatal(at("a"), at("b"), err)
	}
	if err := s.RecordSubFetch("s", now.Add(30*time.Second)); err != nil || at("a") != now.UnixMilli() {
		t.Fatal("written again within a minute", err)
	}
}
