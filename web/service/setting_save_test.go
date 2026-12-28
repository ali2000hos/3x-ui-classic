package service

import (
	"database/sql"
	"path/filepath"
	"testing"
	"time"

	"github.com/mhsanaei/3x-ui/v2/database"
	"github.com/mhsanaei/3x-ui/v2/database/model"
)

func TestUpdateAllSettingKeepsOneRowPerKey(t *testing.T) {
	if err := database.InitDB(filepath.Join(t.TempDir(), "x.db")); err != nil {
		t.Fatal(err)
	}
	defer database.CloseDB()
	s := &SettingService{}
	all, err := s.GetAllSetting()
	if err != nil {
		t.Fatal(err)
	}
	for _, size := range []int{10, 20, 20} {
		all.PageSize = size
		if err := s.UpdateAllSetting(all); err != nil {
			t.Fatal(err)
		}
		got, err := s.GetPageSize()
		if err != nil || got != size {
			t.Fatalf("pageSize = %d, %v; want %d", got, err, size)
		}
	}
	var n int64
	database.GetDB().Model(&model.Setting{}).Where("key = ?", "pageSize").Count(&n)
	if n != 1 {
		t.Fatalf("pageSize rows = %d", n)
	}
	if !database.GetDB().Migrator().HasIndex(&model.Setting{}, "Key") {
		t.Fatal("settings.key is not indexed")
	}
}

func TestSaveSettingsWaitsForAnotherWriter(t *testing.T) {
	p := filepath.Join(t.TempDir(), "x.db")
	if err := database.InitDB(p); err != nil {
		t.Fatal(err)
	}
	defer database.CloseDB()
	s := &SettingService{}
	all, err := s.GetAllSetting()
	if err != nil {
		t.Fatal(err)
	}
	if err := s.UpdateAllSetting(all); err != nil {
		t.Fatal(err)
	}
	other, err := sql.Open("sqlite3", p)
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	other.SetMaxOpenConns(1)
	if _, err := other.Exec("BEGIN IMMEDIATE; UPDATE settings SET value = value WHERE id = 1"); err != nil {
		t.Fatal(err)
	}
	go func() {
		time.Sleep(500 * time.Millisecond)
		other.Exec("COMMIT")
	}()
	all.PageSize = all.PageSize + 7
	err = s.UpdateAllSetting(all)
	if err != nil {
		t.Fatal("save failed while another writer was active:", err)
	}
}
