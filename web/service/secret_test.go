package service

import (
	"bytes"
	"path/filepath"
	"testing"

	"github.com/mhsanaei/3x-ui/v2/database"
)

func TestRotateSecret(t *testing.T) {
	if err := database.InitDB(filepath.Join(t.TempDir(), "x.db")); err != nil {
		t.Fatal(err)
	}
	defer database.CloseDB()
	s := &SettingService{}
	before, err := s.GetSecret()
	if err != nil {
		t.Fatal(err)
	}
	if err := s.RotateSecret(); err != nil {
		t.Fatal(err)
	}
	after, err := s.GetSecret()
	if err != nil || bytes.Equal(before, after) || len(after) != 32 {
		t.Fatal("secret not replaced", err)
	}
}
