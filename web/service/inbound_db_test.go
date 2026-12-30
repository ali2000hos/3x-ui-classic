package service

import (
	"encoding/json"
	"fmt"
	"github.com/mhsanaei/3x-ui/v2/logger"
	"github.com/op/go-logging"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mhsanaei/3x-ui/v2/database"
	"github.com/mhsanaei/3x-ui/v2/database/model"
	"github.com/mhsanaei/3x-ui/v2/xray"
)

func TestInboundStorageSafety(t *testing.T) {
	if err := database.InitDB(filepath.Join(t.TempDir(), "x.db")); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { database.CloseDB() })
	db := database.GetDB()
	logger.InitLogger(logging.CRITICAL)
	s := &InboundService{}
	p = xray.NewProcess(&xray.Config{}) // never started: live API calls just fail

	for _, method := range []string{"aes-128-gcm", "2022-blake3-aes-256-gcm"} {
		in := &model.Inbound{Protocol: model.Shadowsocks, Settings: fmt.Sprintf(`{"method":%q,"clients":[{"email":"a"},{"email":"b","method":"stale"}]}`, method)}
		live, err := s.buildRuntimeInboundForAPI(db, in)
		if err != nil {
			t.Fatal(err)
		}
		var settings struct{ Clients []map[string]any }
		if err := json.Unmarshal([]byte(live.Settings), &settings); err != nil || len(settings.Clients) != 2 {
			t.Fatalf("live Shadowsocks clients: %v", err)
		}
		for _, client := range settings.Clients {
			got, exists := client["method"]
			if strings.HasPrefix(method, "2022-") && exists || !strings.HasPrefix(method, "2022-") && got != method {
				t.Fatalf("live method for %s: %v", method, got)
			}
		}
	}

	// a posted id must not overwrite an existing inbound
	for port := 1001; port <= 1002; port++ {
		in := &model.Inbound{Id: 1, UserId: 1, Port: port, Protocol: model.VLESS, Tag: "in-" + string(rune(port)), Settings: `{"clients":[]}`}
		if _, _, err := s.AddInbound(in); err != nil {
			t.Fatal(err)
		}
	}
	var count int64
	db.Model(model.Inbound{}).Count(&count)
	if count != 2 {
		t.Fatal("inbounds:", count)
	}

	// a used-up client whose inbound resets traffic periodically is not "depleted"
	db.Model(model.Inbound{}).Where("id = 2").Update("traffic_reset", "monthly")
	db.Create(&xray.ClientTraffic{InboundId: 1, Email: "gone", Total: 1, Up: 2})
	db.Create(&xray.ClientTraffic{InboundId: 2, Email: "waits", Total: 1, Up: 2})
	var emails []string
	if err := db.Model(xray.ClientTraffic{}).Where("inbound_id > ?"+depletedClause, -1, 1000).
		Pluck("email", &emails).Error; err != nil {
		t.Fatal(err)
	}
	if len(emails) != 1 || emails[0] != "gone" {
		t.Error("depleted:", emails)
	}

	// resetting traffic switches a used-up client back on in the settings too
	db.Model(model.Inbound{}).Where("id = 2").Update("settings", `{"clients":[{"email":"waits","enable":false}]}`)
	db.Model(xray.ClientTraffic{}).Where("email = ?", "waits").Update("enable", false)
	if err := s.ResetAllClientTraffics(2); err != nil {
		t.Fatal(err)
	}
	var reset model.Inbound
	db.First(&reset, 2)
	if !strings.Contains(reset.Settings, `"enable": true`) {
		t.Error("settings after reset:", reset.Settings)
	}

	// the same for an inbound its own cap switched off, but not a hand-disabled one
	db.Model(model.Inbound{}).Where("id = 1").Updates(map[string]any{"enable": false, "total": 1, "up": 2})
	db.Model(model.Inbound{}).Where("id = 2").Updates(map[string]any{"enable": false, "total": 0})
	if err := s.ResetAllTraffics(); err != nil {
		t.Fatal(err)
	}
	var enabled []int
	db.Model(model.Inbound{}).Where("enable = ?", true).Pluck("id", &enabled)
	if len(enabled) != 1 || enabled[0] != 1 {
		t.Error("enabled after reset:", enabled)
	}

	// neither a request without clients nor an update without credentials may break anything
	if _, err := s.AddInboundClient(&model.Inbound{Id: 1, Settings: `{}`}); err == nil {
		t.Error("a request without clients was accepted")
	}
	db.Model(model.Inbound{}).Where("id = 1").Update("settings", `{"clients":[{"id":"uuid-1","email":"gone"}]}`)
	if _, err := s.UpdateInboundClient(&model.Inbound{Id: 1, Settings: `{"clients":[{"email":"gone","comment":"c"}]}`}, "uuid-1"); err != nil {
		t.Fatal(err)
	}
	var updated model.Inbound
	db.First(&updated, 1)
	if !strings.Contains(updated.Settings, "uuid-1") {
		t.Error("credentials lost:", updated.Settings)
	}

	// the core's API port is taken
	if exists, err := s.checkPortExist(bindAddr{}, 62789, 0, transportTCP); err != nil || !exists {
		t.Error("API port accepted", err)
	}

	// settings without a readable client list are never written over
	p = nil // no core: the sweep below must not try to reach one
	for i, settings := range []string{`{}`, `not json`} {
		email := fmt.Sprintf("broken-%d", i)
		broken := model.Inbound{Tag: email, Port: 4000 + i, UserId: 1, Settings: settings}
		db.Create(&broken)
		db.Create(&xray.ClientTraffic{InboundId: broken.Id, Email: email, Enable: true, Reset: 1, ExpiryTime: 1})
		if _, _, err := s.AddTraffic(nil, nil); err != nil {
			t.Log(err)
		}
		if settings == `not json` {
			if _, err := s.AddInboundClient(&model.Inbound{Id: broken.Id, Settings: `{"clients":[{"id":"u","email":"new"}]}`}); err == nil {
				t.Error("client added to unreadable settings")
			}
		}
		var after model.Inbound
		db.First(&after, broken.Id)
		if after.Settings != settings {
			t.Errorf("settings %q overwritten with %q", settings, after.Settings)
		}
	}

	// purging keeps the statistics of a client whose quota a periodic reset brings back
	periodic := model.Inbound{Tag: "periodic", Port: 5000, UserId: 1, TrafficReset: "daily",
		Settings: `{"clients":[{"email":"kept"},{"email":"expired"},{"email":"fresh"}]}`}
	db.Create(&periodic)
	db.Create(&xray.ClientTraffic{InboundId: periodic.Id, Email: "kept", Total: 1, Up: 2})
	db.Create(&xray.ClientTraffic{InboundId: periodic.Id, Email: "expired", ExpiryTime: 1})
	db.Create(&xray.ClientTraffic{InboundId: periodic.Id, Email: "fresh"})
	if err := s.DelDepletedClients(periodic.Id); err != nil {
		t.Fatal(err)
	}
	var left []string
	db.Model(xray.ClientTraffic{}).Where("inbound_id = ?", periodic.Id).Order("email").Pluck("email", &left)
	if strings.Join(left, ",") != "fresh,kept" {
		t.Error("statistics left:", left)
	}

	// an edit may not blank a credential, and a compact settings string is still found by Telegram id
	hysteria := func(clients string) *model.Inbound {
		return &model.Inbound{Protocol: "hysteria", Settings: `{"clients":[` + clients + `]}`}
	}
	if s.checkCredentialsKept(hysteria(`{"email":"a","auth":"x"}`), hysteria(`{"email":"a","auth":""}`)) == nil {
		t.Error("blanked auth accepted")
	}
	if err := s.checkCredentialsKept(hysteria(`{"email":"a","auth":""}`), hysteria(`{"email":"a","auth":""}`)); err != nil {
		t.Error("unchanged client refused:", err)
	}
	db.Create(&model.Inbound{Tag: "compact", Port: 6000, UserId: 1, Settings: `{"clients":[{"email":"tg","tgId":77}]}`})
	db.Create(&xray.ClientTraffic{InboundId: 1, Email: "tg"})
	if found, err := s.GetClientTrafficTgBot(77); err != nil || len(found) != 1 {
		t.Error("compact tgId not found", len(found), err)
	}

	// a partial API update keeps quota, expiry and subscription id
	p = xray.NewProcess(&xray.Config{}) // never started: live API calls just fail
	partial := model.Inbound{Tag: "partial", Port: 7000, UserId: 1, Protocol: "vless",
		Settings: `{"clients":[{"id":"uuid-p","email":"p","totalGB":5368709120,"expiryTime":1999999999000,"subId":"sub-p","enable":false}]}`}
	db.Create(&partial)
	db.Create(&xray.ClientTraffic{InboundId: partial.Id, Email: "p"})
	if _, err := s.UpdateInboundClient(&model.Inbound{Id: partial.Id, Settings: `{"clients":[{"email":"p","comment":"note"}]}`}, "uuid-p"); err != nil {
		t.Fatal(err)
	}
	var kept model.Inbound
	db.First(&kept, partial.Id)
	for _, want := range []string{`"uuid-p"`, "5368709120", "1999999999000", `"sub-p"`, `"note"`} {
		if !strings.Contains(kept.Settings, want) {
			t.Errorf("partial update lost %s: %s", want, kept.Settings)
		}
	}

	// saving a stale form keeps the usage counted meanwhile
	used := model.Inbound{Tag: "used", Port: 8000, UserId: 1, Protocol: "vless", Up: 100, Down: 200, Settings: `{"clients":[]}`}
	db.Create(&used)
	edited := used
	edited.Up, edited.Down, edited.Remark = 0, 0, "renamed"
	if _, _, err := s.UpdateInbound(&edited); err != nil {
		t.Fatal(err)
	}
	var after model.Inbound
	db.First(&after, used.Id)
	if after.Up != 100 || after.Down != 200 || after.Remark != "renamed" {
		t.Error("counters after edit:", after.Up, after.Down, after.Remark)
	}

	db.Create(&model.Inbound{Tag: "sub", Port: 9000, UserId: 1, Settings: `{"clients":[{"email":"s1","subId":"abc"},{"email":"s2","subId":"other"}]}`})
	db.Create(&xray.ClientTraffic{InboundId: 1, Email: "s1"})
	db.Create(&xray.ClientTraffic{InboundId: 1, Email: "s2"})
	found, err := s.GetClientTrafficsBySubID("abc")
	if err != nil || len(found) != 1 || found[0].Email != "s1" {
		t.Error("by sub id:", len(found), err)
	}
}

func TestQuotaRestartScope(t *testing.T) {
	if err := database.InitDB(filepath.Join(t.TempDir(), "quota.db")); err != nil {
		t.Fatal(err)
	}
	defer database.CloseDB()
	defer publishCore(currentCore())
	publishCore(xray.NewProcess(&xray.Config{})) // no live API
	db := database.GetDB()
	for i, protocol := range []model.Protocol{model.SingBox, model.Mieru, model.TrustTunnel, model.MTProto, model.VLESS} {
		email := string(protocol)
		in := model.Inbound{UserId: 1, Port: 23001 + i, Tag: "inbound-" + email, Enable: true, Protocol: protocol, Settings: fmt.Sprintf(`{"clients":[{"email":%q,"enable":true}]}`, email)}
		if err := db.Create(&in).Error; err != nil {
			t.Fatal(err)
		}
		if err := db.Create(&xray.ClientTraffic{InboundId: in.Id, Email: email, Enable: true, Total: 512, Up: 256, Down: 256}).Error; err != nil {
			t.Fatal(err)
		}
		restart, disabled, err := (&InboundService{}).disableInvalidClients(db)
		fallback := protocol == model.VLESS
		if err != nil || disabled.Count != 1 || disabled.Fallback != fallback || restart != fallback {
			t.Fatal(protocol, restart, disabled, err)
		}
	}
}
