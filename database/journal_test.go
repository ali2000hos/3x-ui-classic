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
	for env, want := range map[string]string{"": "wal", "DELETE": "delete"} {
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

		// reading and then writing in a transaction used to fail while another one wrote
		errs := make(chan error)
		for range 8 {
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
		for range 8 {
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
