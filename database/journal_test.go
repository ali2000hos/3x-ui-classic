package database

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/mhsanaei/3x-ui/v2/database/model"

	"gorm.io/gorm"
)

// The command line tools do not see the service's environment, so they must not
// change the mode it chose.
func TestJournalModeIsLeftAloneOutsideTheService(t *testing.T) {
	t.Setenv("XUI_DB_JOURNAL_MODE", "WAL")
	file := filepath.Join(t.TempDir(), "x-ui.db")
	defer func() { SetJournalMode = false }()
	for i, step := range []struct {
		service bool
		want    string
	}{{false, "delete"}, {true, "wal"}, {false, "wal"}} {
		SetJournalMode = step.service
		if err := InitDB(file); err != nil {
			t.Fatal(err)
		}
		var mode string
		GetDB().Raw("PRAGMA journal_mode").Scan(&mode)
		if err := CloseDB(); err != nil {
			t.Fatal(err)
		}
		if mode != step.want {
			t.Errorf("step %d: journal_mode=%q, want %q", i, mode, step.want)
		}
	}
}

func TestJournalModeAndConcurrentWriters(t *testing.T) {
	SetJournalMode = true
	defer func() { SetJournalMode = false }()
	for env, want := range map[string]string{"": "delete", "WAL": "wal"} {
		t.Setenv("XUI_DB_JOURNAL_MODE", env)
		file := filepath.Join(t.TempDir(), "x-ui.db")
		if err := InitDB(file); err != nil {
			t.Fatal(err)
		}
		var mode string
		var timeout int
		GetDB().Raw("PRAGMA journal_mode").Scan(&mode)
		GetDB().Raw("PRAGMA busy_timeout").Scan(&timeout)
		if mode != want || timeout != 10000 {
			t.Errorf("env %q: journal_mode=%q busy_timeout=%d", env, mode, timeout)
		}
		if info, err := os.Stat(file + "-wal"); want == "wal" && (err != nil || info.Mode().Perm() != 0o600) {
			t.Errorf("write-ahead log: %v %v", info, err)
		}

		// reading and then writing in a transaction used to fail while another one wrote;
		// without WAL transactions stay as they were
		writers := 0
		if want == "wal" {
			writers = 8
		}
		errs := make(chan error)
		for range writers {
			go func() {
				var err error
				for i := 0; i < 20 && err == nil; i++ {
					err = GetDB().Transaction(func(tx *gorm.DB) error {
						var count int64
						if err := tx.Model(&model.Setting{}).Count(&count).Error; err != nil {
							return err
						}
						return tx.Create(&model.Setting{Key: "k", Value: "v"}).Error
					})
				}
				errs <- err
			}()
		}
		for range writers {
			if err := <-errs; err != nil {
				t.Error(err)
			}
		}

		if err := CloseDB(); err != nil {
			t.Fatal(err)
		}
		if _, err := os.Stat(file + "-wal"); !os.IsNotExist(err) {
			t.Errorf("env %q: a closed database must be one file, log: %v", env, err)
		}
	}
}

// Turning WAL off again folds the log back and keeps what was written.
func TestTurningWALOffKeepsTheData(t *testing.T) {
	SetJournalMode = true
	defer func() { SetJournalMode = false }()
	file := filepath.Join(t.TempDir(), "x-ui.db")
	for _, step := range []struct{ env, mode string }{{"WAL", "wal"}, {"", "delete"}} {
		t.Setenv("XUI_DB_JOURNAL_MODE", step.env)
		if err := InitDB(file); err != nil {
			t.Fatal(err)
		}
		if step.env == "WAL" {
			if err := GetDB().Create(&model.Setting{Key: "kept", Value: "yes"}).Error; err != nil {
				t.Fatal(err)
			}
			// what a crash would leave behind: the file and its log, never closed
			crashed := filepath.Join(t.TempDir(), "x-ui.db")
			for _, suffix := range []string{"", "-wal"} {
				data, err := os.ReadFile(file + suffix)
				if err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(crashed+suffix, data, 0o600); err != nil {
					t.Fatal(err)
				}
			}
			defer func() {
				t.Setenv("XUI_DB_JOURNAL_MODE", "")
				if err := InitDB(crashed); err != nil {
					t.Fatal(err)
				}
				defer CloseDB()
				var mode string
				var kept model.Setting
				GetDB().Raw("PRAGMA journal_mode").Scan(&mode)
				if err := GetDB().Where("key = ?", "kept").First(&kept).Error; err != nil || mode != "delete" {
					t.Errorf("after a crash: mode %q, %v", mode, err)
				}
			}()
		}
		var mode string
		var kept model.Setting
		GetDB().Raw("PRAGMA journal_mode").Scan(&mode)
		if err := GetDB().Where("key = ?", "kept").First(&kept).Error; err != nil || mode != step.mode || kept.Value != "yes" {
			t.Errorf("env %q: mode %q, value %q, %v", step.env, mode, kept.Value, err)
		}
		if err := CloseDB(); err != nil {
			t.Fatal(err)
		}
	}
}
