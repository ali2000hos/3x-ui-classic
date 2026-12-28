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

func TestNamedAPITokens(t *testing.T) {
	if err := database.InitDB(filepath.Join(t.TempDir(), "x.db")); err != nil {
		t.Fatal(err)
	}
	defer database.CloseDB()
	s := &SettingService{}
	unnamed, err := s.NewAPIToken(APITokenFull, 0)
	if err != nil {
		t.Fatal(err)
	}
	bot, err := s.NewNamedAPIToken("bot", APITokenRead, 30)
	if err != nil {
		t.Fatal(err)
	}
	shop, err := s.NewNamedAPIToken("shop", APITokenFull, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.NewNamedAPIToken("bot", APITokenFull, 0); err == nil {
		t.Fatal("same name twice")
	}
	if s.APITokenScope(unnamed) != APITokenFull || s.APITokenScope(bot) != APITokenRead || s.APITokenScope(shop) != APITokenFull {
		t.Fatal("scopes")
	}
	if err := s.SetAPITokenEnabled("bot", false); err != nil || s.APITokenScope(bot) != "" || s.APITokenScope(shop) == "" {
		t.Fatal("disable one", err)
	}
	if err := s.SetAPITokenEnabled("bot", true); err != nil || s.APITokenScope(bot) != APITokenRead {
		t.Fatal("enable again", err)
	}
	if err := s.RevokeNamedAPIToken("shop"); err != nil || s.APITokenScope(shop) != "" || s.APITokenScope(bot) == "" {
		t.Fatal("revoke one", err)
	}
	if s.RevokeNamedAPIToken("shop") == nil || s.SetAPITokenEnabled("none", true) == nil {
		t.Fatal("unknown names")
	}
}

func TestRotateNamedAPIToken(t *testing.T) {
	if err := database.InitDB(filepath.Join(t.TempDir(), "x.db")); err != nil {
		t.Fatal(err)
	}
	defer database.CloseDB()
	s := &SettingService{}
	old, err := s.NewNamedAPIToken("bot", APITokenRead, 30)
	if err != nil {
		t.Fatal(err)
	}
	next, err := s.RotateNamedAPIToken("bot")
	if err != nil || s.APITokenScope(old) != "" || s.APITokenScope(next) != APITokenRead {
		t.Fatal("rotate", err)
	}
	if tokens, err := s.NamedAPITokens(); err != nil || len(tokens) != 1 || tokens[0].Expires == 0 {
		t.Fatal("lifetime kept", tokens, err)
	}
	if err := s.SetAPITokenScope("bot", APITokenFull); err != nil || s.APITokenScope(next) != APITokenFull {
		t.Fatal("scope", err)
	}
	if s.SetAPITokenScope("bot", "admin") == nil {
		t.Fatal("unknown scope")
	}
	if _, err := s.RotateNamedAPIToken("none"); err == nil {
		t.Fatal("unknown name")
	}
}
