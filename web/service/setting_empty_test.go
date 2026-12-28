package service

import (
	"path/filepath"
	"testing"

	"github.com/mhsanaei/3x-ui/v2/database"
)

func TestEmptySettingFallsBackToDefault(t *testing.T) {
	if err := database.InitDB(filepath.Join(t.TempDir(), "x-ui.db")); err != nil {
		t.Fatal(err)
	}
	defer database.CloseDB()
	s := &SettingService{}
	for _, key := range []string{"webPort", "subEnable"} {
		if err := s.saveSetting(key, ""); err != nil {
			t.Fatal(err)
		}
	}
	if port, err := s.GetPort(); err != nil || port == 0 {
		t.Error("port", port, err)
	}
	if _, err := s.GetSubEnable(); err != nil {
		t.Error(err)
	}
	if _, err := s.GetAllSetting(); err != nil {
		t.Error(err)
	}
}
