package service

import (
	"path/filepath"
	"testing"

	"github.com/mhsanaei/3x-ui/v2/database"
	"github.com/mhsanaei/3x-ui/v2/database/model"
)

func TestGetClientEmails(t *testing.T) {
	if err := database.InitDB(filepath.Join(t.TempDir(), "x.db")); err != nil {
		t.Fatal(err)
	}
	defer database.CloseDB()
	for i, settings := range []string{
		`{"clients":[{"email":"b"},{"email":""},{"id":"x"}]}`, `{"clients":[{"email":"a"},{"email":"b"}]}`, `{}`,
	} {
		database.GetDB().Create(&model.Inbound{Tag: string(rune('a' + i)), Settings: settings})
	}
	got, err := (&InboundService{}).GetClientEmails()
	if err != nil || got != `["a","b"]` {
		t.Fatalf("%s %v", got, err)
	}
}
