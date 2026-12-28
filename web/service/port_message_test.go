package service

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/mhsanaei/3x-ui/v2/database"
	"github.com/mhsanaei/3x-ui/v2/database/model"
)

func TestPortTakenNamesTheOwner(t *testing.T) {
	if err := database.InitDB(filepath.Join(t.TempDir(), "x.db")); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { database.CloseDB() })
	database.GetDB().Create(&model.Inbound{Port: 443, Remark: "main", Protocol: model.VLESS, Tag: "inbound-443"})

	msg := portTakenError(bindAddr{}, 443, 0, transportTCP).Error()
	for _, want := range []string{"443", `"main"`, "vless", "inbound-443"} {
		if !strings.Contains(msg, want) {
			t.Error("missing", want, "in", msg)
		}
	}
	if msg := portTakenError(bindAddr{}, 62789, 0, transportTCP).Error(); !strings.Contains(msg, "Xray API") {
		t.Error(msg)
	}
}
