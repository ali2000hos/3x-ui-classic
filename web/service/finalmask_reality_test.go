package service

import (
	"path/filepath"
	"testing"

	"github.com/mhsanaei/3x-ui/v2/database"
	"github.com/mhsanaei/3x-ui/v2/database/model"
	"github.com/mhsanaei/3x-ui/v2/logger"
	"github.com/mhsanaei/3x-ui/v2/xray"

	"github.com/op/go-logging"
)

func TestRealityFinalMask(t *testing.T) {
	bad := `{"security":"reality","finalmask":{"tcp":[{"type":"fragment"}]}}`
	if checkRealityFinalMask(bad) == nil {
		t.Error("TCP mask with REALITY accepted")
	}
	for _, fine := range []string{
		``,
		`{"security":"tls","finalmask":{"tcp":[{"type":"fragment"}]}}`,
		`{"security":"reality","finalmask":{"udp":[{"type":"noise"}]}}`,
		`{"security":"reality","finalmask":{"tcp":[]}}`,
	} {
		if err := checkRealityFinalMask(fine); err != nil {
			t.Error(fine, err)
		}
	}
}

func TestInboundSaveFailureChangesNothing(t *testing.T) {
	logger.InitLogger(logging.CRITICAL)
	if err := database.InitDB(filepath.Join(t.TempDir(), "x.db")); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { database.CloseDB() })
	p = xray.NewProcess(&xray.Config{})
	db := database.GetDB()
	s := &InboundService{}
	stored := &model.Inbound{Port: 4000, Protocol: model.VLESS, Tag: "inbound-4000",
		Settings: `{"clients":[{"id":"uuid-1","email":"a"},{"id":"uuid-2","email":"b"}]}`}
	db.Create(stored)
	db.Create(&xray.ClientTraffic{InboundId: stored.Id, Email: "a"})
	db.Create(&xray.ClientTraffic{InboundId: stored.Id, Email: "b"})
	if err := db.Exec(`CREATE TRIGGER fail BEFORE UPDATE ON inbounds BEGIN SELECT RAISE(ABORT,'boom'); END`).Error; err != nil {
		t.Fatal(err)
	}

	update := *stored
	update.Settings = `{"clients":[{"id":"uuid-1","email":"a"}]}`
	if _, _, err := s.UpdateInbound(&update); err == nil {
		t.Fatal("the failed save was not reported")
	}
	added := &model.Inbound{Id: stored.Id, Settings: `{"clients":[{"id":"uuid-3","email":"c"}]}`}
	if _, err := s.AddInboundClient(added); err == nil {
		t.Fatal("the failed save was not reported")
	}
	var emails []string
	db.Model(xray.ClientTraffic{}).Order("email").Pluck("email", &emails)
	if len(emails) != 2 || emails[0] != "a" || emails[1] != "b" {
		t.Error("client rows after failed saves:", emails)
	}
}
