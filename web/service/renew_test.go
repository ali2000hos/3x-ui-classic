package service

import (
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mhsanaei/3x-ui/v2/database"
	"github.com/mhsanaei/3x-ui/v2/database/model"
	"github.com/mhsanaei/3x-ui/v2/logger"
	"github.com/mhsanaei/3x-ui/v2/xray"
	"github.com/op/go-logging"
)

// Auto renew and start-on-first-use across several inbounds: each client gets its own result.
func TestRenewSeveralInbounds(t *testing.T) {
	if err := database.InitDB(filepath.Join(t.TempDir(), "x.db")); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { database.CloseDB() })
	logger.InitLogger(logging.CRITICAL)
	db := database.GetDB()
	old := p
	p = nil
	t.Cleanup(func() { p = old })
	now := time.Now().UnixMilli()

	for i, settings := range []string{
		`{"clients":[{"email":"a","enable":false},{"email":"b","enable":true}]}`,
		`{"clients":[{"email":"c","enable":true},{"email":"d","expiryTime":-86400000}]}`,
	} {
		db.Create(&model.Inbound{Tag: string(rune('x' + i)), Port: 1000 + i, Settings: settings})
	}
	db.Create(&xray.ClientTraffic{InboundId: 1, Email: "a", Reset: 1, ExpiryTime: now - 1000, Up: 5})
	db.Create(&xray.ClientTraffic{InboundId: 1, Email: "b", Enable: true, ExpiryTime: now - 1000, Up: 5})
	db.Create(&xray.ClientTraffic{InboundId: 2, Email: "c", Enable: true, Reset: 2, ExpiryTime: now - 1000, Up: 5})
	db.Create(&xray.ClientTraffic{InboundId: 2, Email: "d", Enable: true, ExpiryTime: -86400000})

	s := &InboundService{}
	if _, count, err := s.autoRenewClients(db, time.UTC); err != nil || count != 2 {
		t.Fatal(count, err)
	}
	rows := map[string]xray.ClientTraffic{}
	var list []xray.ClientTraffic
	db.Find(&list)
	for _, r := range list {
		rows[r.Email] = r
	}
	if a := rows["a"]; !a.Enable || a.Up != 0 || a.ExpiryTime != now-1000+86400000 {
		t.Error("a:", a)
	}
	if b := rows["b"]; b.Up != 5 || b.ExpiryTime != now-1000 {
		t.Error("b must not renew:", b)
	}
	if c := rows["c"]; c.Up != 0 || c.ExpiryTime != now-1000+2*86400000 {
		t.Error("c:", c)
	}
	var first model.Inbound
	db.First(&first, 1)
	if strings.Contains(first.Settings, `"enable": false`) {
		t.Error("renewed client still off:", first.Settings)
	}

	d := rows["d"]
	if _, err := s.adjustTraffics(db, []*xray.ClientTraffic{&d}, map[string]*xray.ClientTraffic{d.Email: {Up: 1}}); err != nil {
		t.Fatal(err)
	}
	if d.ExpiryTime < now+86000000 {
		t.Error("first use expiry:", d.ExpiryTime)
	}
}
