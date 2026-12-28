package service

import (
	"path/filepath"
	"testing"

	"github.com/mhsanaei/3x-ui/v2/database"
	"github.com/mhsanaei/3x-ui/v2/database/model"
)

// One client's rename must not decide which rows the next rename or delete touches.
func TestClientExtrasSurviveEarlierRename(t *testing.T) {
	if err := database.InitDB(filepath.Join(t.TempDir(), "x.db")); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { database.CloseDB() })
	db := database.GetDB()
	for _, email := range []string{"a", "b"} {
		if err := db.Create(&model.ClientDeviceLimit{Email: email, Devices: 1}).Error; err != nil {
			t.Fatal(err)
		}
	}
	for _, rename := range [][2]string{{"a", "a2"}, {"b", "b2"}} {
		if err := renameClientExtras(db, rename[0], rename[1]); err != nil {
			t.Fatal(err)
		}
	}
	if err := dropClientExtras(db, "a2"); err != nil {
		t.Fatal(err)
	}
	var left []model.ClientDeviceLimit
	if err := db.Find(&left).Error; err != nil || len(left) != 1 || left[0].Email != "b2" {
		t.Fatal(err, left)
	}
}
