package service

import (
	"path/filepath"
	"testing"

	"github.com/mhsanaei/3x-ui/v2/database"
	"github.com/mhsanaei/3x-ui/v2/database/model"
	"github.com/mhsanaei/3x-ui/v2/xray"
)

func TestTrafficKeptWhenTheWriteFails(t *testing.T) {
	if err := database.InitDB(filepath.Join(t.TempDir(), "x.db")); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { database.CloseDB(); pendingTraffic = trafficSample{} })
	db := database.GetDB()
	db.Create(&model.Inbound{Id: 1, Port: 1, Tag: "a", Settings: `{}`})
	s := &InboundService{}
	sample := func() []*xray.Traffic { return []*xray.Traffic{{IsInbound: true, Tag: "a", Up: 3, Down: 4}} }

	db.Exec("CREATE TRIGGER full BEFORE UPDATE ON inbounds BEGIN SELECT RAISE(ABORT, 'disk full'); END")
	if _, _, err := s.AddTraffic(sample(), nil); err == nil {
		t.Fatal("the failed write was not reported")
	}
	db.Exec("DROP TRIGGER full")
	if _, _, err := s.AddTraffic(sample(), nil); err != nil {
		t.Fatal(err)
	}
	var inbound model.Inbound
	db.First(&inbound, 1)
	if inbound.Up != 6 || inbound.Down != 8 {
		t.Fatal("kept:", inbound.Up, inbound.Down)
	}
}
