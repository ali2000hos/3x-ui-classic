package service

import (
	"path/filepath"
	"testing"

	"github.com/mhsanaei/3x-ui/v2/database"
)

func TestAPIToken(t *testing.T) {
	if err := database.InitDB(filepath.Join(t.TempDir(), "x.db")); err != nil {
		t.Fatal(err)
	}
	defer database.CloseDB()
	s := &SettingService{}
	if s.APITokenScope("") != "" || s.APITokenScope("x") != "" {
		t.Fatal("there is no token until one is made")
	}
	if _, err := s.NewAPIToken("admin", 1); err == nil {
		t.Fatal("unknown scope")
	}
	first, err := s.NewAPIToken(APITokenRead, 1)
	if err != nil || s.APITokenScope(first) != APITokenRead {
		t.Fatal("read token", err)
	}
	second, err := s.NewAPIToken(APITokenFull, 0)
	if err != nil || s.APITokenScope(second) != APITokenFull || s.APITokenScope(first) != "" {
		t.Fatal("a new token replaces the old one", err)
	}
	if err := s.saveSetting("apiToken", `{"hash":"`+tokenHash(second)+`","scope":"full","expires":1}`); err != nil {
		t.Fatal(err)
	}
	if s.APITokenScope(second) != "" {
		t.Fatal("expired")
	}
	if err := s.RevokeAPIToken(); err != nil || s.APITokenScope(second) != "" {
		t.Fatal("revoked", err)
	}
}
