package service

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/mhsanaei/3x-ui/v2/database"
	"github.com/mhsanaei/3x-ui/v2/database/model"
)

func TestTelegramIDSentAsTextIsStoredAsNumber(t *testing.T) {
	got := freeTunnelClients(`{"clients":[{"email":"a","tgId":" 42 "},{"email":"b","tgId":""},{"email":"c","tgId":"@x"}]}`)
	for _, want := range []string{`"tgId": 42`, `"tgId": 0`, `"tgId": "@x"`} {
		if !strings.Contains(got, want) {
			t.Error(want, "not in", got)
		}
	}
}

func TestMigrationTurnsAnEmptyTelegramIDIntoZero(t *testing.T) {
	if err := database.InitDB(filepath.Join(t.TempDir(), "x.db")); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { database.CloseDB() })
	db := database.GetDB()
	db.Create(&model.Inbound{Id: 1, Port: 1, Tag: "a", Protocol: model.VLESS, StreamSettings: `{}`, Settings: `{"clients":[{"email":"a","tgId":""},{"email":"b","tgId":"42"}]}`})
	if err := (&InboundService{}).MigrationRequirements(); err != nil {
		t.Fatal(err)
	}
	var inbound model.Inbound
	db.First(&inbound, 1)
	for _, want := range []string{`"tgId": 0`, `"tgId": 42`} {
		if !strings.Contains(inbound.Settings, want) {
			t.Error(want, "not in", inbound.Settings)
		}
	}
}

// The installer rolls back on this error; without it a client would run with no traffic row.
func TestFailedMigrationIsReportedAndUndone(t *testing.T) {
	if err := database.InitDB(filepath.Join(t.TempDir(), "x.db")); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { database.CloseDB() })
	service := &InboundService{}
	if err := service.MigrateDB(); err != nil { // a panel without inbounds
		t.Fatal(err)
	}
	db := database.GetDB()
	db.Create(&model.Inbound{Id: 1, Port: 1, Tag: "a", Protocol: model.VLESS, StreamSettings: `{}`, Settings: `{"clients":[{"email":"a","tgId":""}]}`})
	db.Exec(`CREATE TRIGGER fail BEFORE INSERT ON client_traffics BEGIN SELECT RAISE(FAIL, 'disk'); END`)
	if service.MigrateDB() == nil {
		t.Error("a failed migration reported success")
	}
	var inbound model.Inbound
	db.First(&inbound, 1)
	if !strings.Contains(inbound.Settings, `"tgId":""`) {
		t.Error("half of the migration was kept:", inbound.Settings)
	}
}
