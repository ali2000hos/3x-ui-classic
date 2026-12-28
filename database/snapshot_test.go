package database

import (
	"path/filepath"
	"testing"
)

func TestSnapshotIsAValidDatabase(t *testing.T) {
	if err := InitDB(filepath.Join(t.TempDir(), "x-ui.db")); err != nil {
		t.Fatal(err)
	}
	defer CloseDB()
	data, err := Snapshot()
	if err != nil || len(data) < 100 || string(data[:15]) != "SQLite format 3" {
		t.Fatal(len(data), err)
	}
}
