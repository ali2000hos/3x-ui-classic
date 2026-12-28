package service

import (
	"path/filepath"
	"testing"

	"github.com/mhsanaei/3x-ui/v2/database"
	"github.com/mhsanaei/3x-ui/v2/database/model"
	"github.com/mhsanaei/3x-ui/v2/xray"
)

func TestClientHistory(t *testing.T) {
	if err := database.InitDB(filepath.Join(t.TempDir(), "x.db")); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { database.CloseDB() })
	db := database.GetDB()
	db.Create(&xray.ClientTraffic{Email: "a", Enable: true, Up: 3, Down: 4})
	extras := &ClientExtrasService{}
	history := func() *ClientHistory {
		result, err := extras.History("a")
		if err != nil {
			t.Fatal(err)
		}
		return result
	}
	before := model.Client{Email: "a", ID: "old-secret", Enable: true}
	after := model.Client{Email: "a", ID: "new-secret", TotalGB: 10, Enable: true}

	recordUsage(db, "reset", "email = ?", "a")
	recordChanges(db, clientChanges(before, after))
	if got := history(); got.Enabled || len(got.Periods)+len(got.Changes) != 0 {
		t.Fatal("recorded while off", got)
	}

	if err := extras.SetHistoryEnabled(true); err != nil {
		t.Fatal(err)
	}
	if err := (&InboundService{}).ResetClientTrafficByEmail("a"); err != nil {
		t.Fatal(err)
	}
	got := history()
	if !got.Enabled || len(got.Periods) != 1 || got.Periods[0].Up != 3 || got.Periods[0].Down != 4 {
		t.Fatal(got)
	}
	for range clientChangeKept {
		recordChanges(db, clientChanges(before, after))
	}
	got = history()
	if len(got.Changes) != clientChangeKept {
		t.Fatal(len(got.Changes))
	}
	for _, change := range got.Changes {
		if change.OldValue == "old-secret" || change.NewValue == "new-secret" {
			t.Fatal("a credential was written")
		}
	}
	// the settings form must keep working with a key it does not know
	if _, err := (&SettingService{}).GetAllSetting(); err != nil {
		t.Fatal(err)
	}
}
