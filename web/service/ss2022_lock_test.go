package service

import (
	"path/filepath"
	"testing"

	"github.com/mhsanaei/3x-ui/v2/database"
	"github.com/mhsanaei/3x-ui/v2/database/model"
)

func TestShadowsocks2022NeverLeftWithoutAUser(t *testing.T) {
	for method, locked := range map[string]int{"2022-blake3-aes-128-gcm": 1, "2022-blake3-aes-256-gcm": 1, "chacha20-ietf-poly1305": 0} {
		if got := len(lockShadowsocks2022(map[string]any{"method": method})); got != locked {
			t.Error(method, got)
		}
	}
}

func TestEmptied2022InboundNeedsTheLock(t *testing.T) {
	if err := database.InitDB(filepath.Join(t.TempDir(), "x.db")); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { database.CloseDB() })
	db := database.GetDB()
	db.Create(&model.Inbound{Id: 1, Port: 1, Protocol: model.Shadowsocks, Tag: "a", Enable: true,
		Settings: `{"method":"2022-blake3-aes-128-gcm","clients":[{"email":"a","password":"x","enable":false}]}`})
	db.Create(&model.Inbound{Id: 2, Port: 2, Protocol: model.Shadowsocks, Tag: "b", Enable: true,
		Settings: `{"method":"2022-blake3-aes-128-gcm","clients":[{"email":"b","password":"x","enable":true}]}`})
	s := &InboundService{}
	if !s.needsLock(db, 1) || s.needsLock(db, 2) {
		t.Fatal(s.needsLock(db, 1), s.needsLock(db, 2))
	}
}
