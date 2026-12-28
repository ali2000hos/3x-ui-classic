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

func TestLegacySecretAndPath(t *testing.T) {
	if err := database.InitDB(filepath.Join(t.TempDir(), "upgrade.db")); err != nil {
		t.Fatal(err)
	}
	defer database.CloseDB()
	s := &SettingService{}
	if err := s.saveSetting("secret", "legacy"); err != nil {
		t.Fatal(err)
	}
	t.Setenv("XUI_ROTATE_LEGACY_SECRET", "false")
	first, err := s.GetSecret()
	if err != nil || string(first) != "legacy" {
		t.Fatal("unexpected default rotation")
	}
	t.Setenv("XUI_ROTATE_LEGACY_SECRET", "true")
	next, err := s.GetSecret()
	if err != nil || len(next) != 32 || bytes.Equal(first, next) {
		t.Fatal("legacy key not replaced")
	}
	again, err := s.GetSecret()
	if err != nil || !bytes.Equal(next, again) {
		t.Fatal("key rotated twice")
	}
	for _, pair := range [][2]string{{"/old/", "/"}, {"/new/", "/old/"}, {"/new/", "/old/"}} {
		if old, err := s.PreviousCookiePath(pair[0]); err != nil || old != pair[1] {
			t.Fatal(old, err)
		}
	}
}
