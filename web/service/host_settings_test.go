package service

import (
	"path/filepath"
	"testing"

	"github.com/mhsanaei/3x-ui/v2/database"
	"github.com/mhsanaei/3x-ui/v2/database/model"
)

func TestHostSettingsSurviveImport(t *testing.T) {
	dir := t.TempDir()
	s := &SettingService{}
	open := func(name string) {
		if err := database.InitDB(filepath.Join(dir, name)); err != nil {
			t.Fatal(err)
		}
	}
	open("host.db")
	s.saveSetting("webPort", "1111")
	s.saveSetting("webCertFile", "") // an empty value counts too
	host, err := readHostSettings()
	if err != nil {
		t.Fatal(err)
	}
	database.CloseDB()

	open("backup.db")
	t.Cleanup(func() { database.CloseDB() })
	for key, value := range map[string]string{"webPort": "2222", "webCertFile": "/other.pem", "webBasePath": "/other/", "tgBotToken": "kept"} {
		s.saveSetting(key, value)
	}
	writeHostSettings(host)

	got := map[string]string{}
	var rows []model.Setting
	database.GetDB().Find(&rows)
	for _, row := range rows {
		got[row.Key] = row.Value
	}
	if got["webPort"] != "1111" || got["webCertFile"] != "" || got["tgBotToken"] != "kept" {
		t.Error(got)
	}
	if _, has := got["webBasePath"]; has {
		t.Error("imported base path survived on a server that used the default:", got["webBasePath"])
	}
}
