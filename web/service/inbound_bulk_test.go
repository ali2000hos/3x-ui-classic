package service

import (
	"fmt"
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

func TestBulkClients(t *testing.T) {
	if err := database.InitDB(filepath.Join(t.TempDir(), "x.db")); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { database.CloseDB() })
	db := database.GetDB()
	s := &InboundService{}
	// switched off, so the running core is not involved
	db.Create(&model.Inbound{Id: 1, Port: 1, Protocol: model.VLESS, Tag: "a", Enable: false,
		StreamSettings: `{"network":"tcp","security":"reality"}`,
		Settings: `{"clients":[{"id":"1","email":"a","enable":true},{"id":"2","email":"b","enable":true},` +
			`{"id":"3","email":"bridge","enable":true,"reverse":{"tag":"r"}}]}`})
	for _, email := range []string{"a", "b", "bridge"} {
		db.Create(&xray.ClientTraffic{InboundId: 1, Email: email, Enable: true})
	}

	run := func(action, flow string, emails ...string) *BulkClientsResult {
		t.Helper()
		result, _, err := s.BulkClients(1, &BulkClientsRequest{Action: action, Flow: flow, Emails: emails})
		if err != nil {
			t.Fatal(err)
		}
		return result
	}
	stored := func() string {
		var in model.Inbound
		db.First(&in, 1)
		return in.Settings
	}

	if r := run("disable", "", "a", "bridge"); r.Changed != 1 || len(r.Skipped) != 1 {
		t.Fatal(r)
	}
	var off int64
	db.Model(xray.ClientTraffic{}).Where("enable = ?", false).Count(&off)
	if off != 1 || strings.Count(stored(), `"enable": false`) != 1 {
		t.Error("disable:", off, stored())
	}
	if r := run("flow", "xtls-rprx-vision", "a", "b"); r.Changed != 2 {
		t.Fatal(r)
	}
	if _, _, err := s.BulkClients(1, &BulkClientsRequest{Action: "flow", Flow: "nope", Emails: []string{"a"}}); err == nil {
		t.Error("unknown flow accepted")
	}
	run("delete", "", "a")
	var rows int64
	db.Model(xray.ClientTraffic{}).Count(&rows)
	if rows != 2 || strings.Contains(stored(), `"email": "a"`) {
		t.Error("delete:", rows, stored())
	}
	if _, _, err := s.BulkClients(1, &BulkClientsRequest{Action: "delete", Emails: []string{"b", "bridge"}}); err != nil {
		t.Error("only the skipped tunnel client would remain:", err)
	}
	db.Model(model.Inbound{}).Where("id = 1").Update("settings", `{"clients":[{"id":"1","email":"last"}]}`)
	if _, _, err := s.BulkClients(1, &BulkClientsRequest{Action: "delete", Emails: []string{"last"}}); err == nil {
		t.Error("the last client was deleted")
	}
	db.Model(model.Inbound{}).Where("id = 1").Update("enable", true)
	snapshot, err := s.GetInbound(1)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.BulkClients(1, &BulkClientsRequest{Action: "deleteAll", Revision: snapshot.Revision, Emails: []string{"last", "gone"}}); err == nil {
		t.Fatal("stale selection accepted")
	}
	const replaced = `{"clients":[{"id":"replacement","email":"last"}]}`
	db.Model(model.Inbound{}).Where("id = 1").Update("settings", replaced)
	db.Create(&xray.ClientTraffic{InboundId: 1, Email: "last", Up: 17})
	for _, revision := range []string{"", snapshot.Revision} {
		if _, _, err := s.BulkClients(1, &BulkClientsRequest{Action: "deleteAll", Revision: revision, Emails: []string{"last"}}); err == nil {
			t.Fatal("missing or stale revision accepted")
		}
		var stat xray.ClientTraffic
		if stored() != replaced || db.Where("email = ?", "last").First(&stat).Error != nil || stat.Up != 17 {
			t.Fatal("replacement client or its usage changed")
		}
	}
	current, err := s.GetInbound(1)
	if err != nil {
		t.Fatal(err)
	}
	result, restart, err := s.BulkClients(1, &BulkClientsRequest{Action: "deleteAll", Revision: current.Revision, Emails: []string{"last"}})
	var empty model.Inbound
	db.First(&empty, 1)
	if err != nil || !restart || result.Changed != 1 || empty.Enable || strings.Contains(empty.Settings, "last") {
		t.Fatal("failed to disable emptied inbound", err)
	}
}

func TestBulkAdjust(t *testing.T) {
	if err := database.InitDB(filepath.Join(t.TempDir(), "x.db")); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { database.CloseDB() })
	db := database.GetDB()
	s := &InboundService{}
	day := int64(86400000)
	later := time.Now().UnixMilli() + 10*day
	db.Create(&model.Inbound{Id: 1, Port: 1, Protocol: model.VLESS, Tag: "a", Enable: false,
		Settings: fmt.Sprintf(`{"clients":[{"email":"limited","enable":true,"expiryTime":%d,"totalGB":100},`+
			`{"email":"delayed","enable":true,"expiryTime":%d,"totalGB":0},`+
			`{"email":"forever","enable":true,"expiryTime":0,"totalGB":0},`+
			`{"email":"spent","enable":false,"expiryTime":0,"totalGB":100},`+
			`{"email":"off","enable":false,"expiryTime":0,"totalGB":100}]}`, later, -day)})
	db.Create(&xray.ClientTraffic{InboundId: 1, Email: "limited", Enable: true, Total: 100, ExpiryTime: later})
	db.Create(&xray.ClientTraffic{InboundId: 1, Email: "delayed", Enable: true})
	db.Create(&xray.ClientTraffic{InboundId: 1, Email: "forever", Enable: true})
	db.Create(&xray.ClientTraffic{InboundId: 1, Email: "spent", Total: 100, Up: 120})
	db.Model(xray.ClientTraffic{}).Where("email = ?", "spent").Update("enable", false)
	db.Create(&xray.ClientTraffic{InboundId: 1, Email: "off", Total: 100})
	db.Model(xray.ClientTraffic{}).Where("email = ?", "off").Update("enable", false)

	result, _, err := s.BulkClients(1, &BulkClientsRequest{Action: "adjust", AddDays: 5, AddBytes: 50,
		Emails: []string{"limited", "delayed", "forever", "spent", "off"}})
	if err != nil {
		t.Fatal(err)
	}
	if result.Changed != 4 || len(result.Skipped) != 1 || result.Skipped[0] != "forever" {
		t.Fatal(result)
	}
	rows := map[string]xray.ClientTraffic{}
	var all []xray.ClientTraffic
	db.Find(&all)
	for _, row := range all {
		rows[row.Email] = row
	}
	if r := rows["limited"]; r.Total != 150 || r.ExpiryTime != later+5*day {
		t.Error("limited", r.Total, r.ExpiryTime)
	}
	if r := rows["delayed"]; r.Total != 0 || r.ExpiryTime != -6*day {
		t.Error("delayed", r.Total, r.ExpiryTime)
	}
	if !rows["spent"].Enable || rows["off"].Enable {
		t.Error("only the used-up client comes back", rows["spent"].Enable, rows["off"].Enable)
	}
}

func TestImportClients(t *testing.T) {
	if err := database.InitDB(filepath.Join(t.TempDir(), "x.db")); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { database.CloseDB() })
	db := database.GetDB()
	logger.InitLogger(logging.CRITICAL)
	p = xray.NewProcess(&xray.Config{}) // never started: live API calls just fail
	s := &InboundService{}
	db.Create(&model.Inbound{Id: 1, Port: 1, Protocol: model.VLESS, Tag: "a",
		Settings: `{"clients":[{"id":"1","email":"Here","enable":true}]}`})
	db.Create(&xray.ClientTraffic{InboundId: 1, Email: "Here", Up: 7})

	if _, _, err := s.ImportClients(1, `{"protocol":"trojan","clients":[{"email":"x","password":"p"}]}`); err == nil {
		t.Error("another protocol accepted")
	}
	result, _, err := s.ImportClients(1, `{"protocol":"vless","clients":[`+
		`{"id":"2","email":"here","up":99},`+
		`{"id":"3","email":"new","enable":true,"flow":"xtls-rprx-vision","up":5,"down":6,"allTime":20,"resetCount":4},`+
		`{"id":"4","email":"tunnel","reverse":{"tag":"r"}}]}`)
	if err != nil {
		t.Fatal(err)
	}
	if result.RowErrors[1] != "duplicate email" || result.RowErrors[3] != "reverse tunnel" {
		t.Fatal(result)
	}
	if result.Changed != 1 || len(result.Skipped) != 2 {
		t.Fatal(result)
	}
	var row, old xray.ClientTraffic
	db.Where("email = ?", "new").First(&row)
	db.Where("email = ?", "Here").First(&old)
	if row.Up != 5 || row.Down != 6 || row.AllTime != 20 || row.ResetCount != 4 || old.Up != 7 {
		t.Error("counters:", row, old)
	}
	var in model.Inbound
	db.First(&in, 1)
	if strings.Contains(in.Settings, "flow") || strings.Contains(in.Settings, "allTime") || strings.Contains(in.Settings, "resetCount") {
		t.Error(in.Settings)
	}
	rows := []string{`{"email":"bad name"}`, `{"email":"missing"}`}
	for i := range 250 {
		rows = append(rows, fmt.Sprintf(`{"id":"u%d","email":"u%d","up":%d}`, i, i, i))
	}
	batch := `{"protocol":"vless","clients":[` + strings.Join(rows, ",") + `]}`
	if err := db.Create(&xray.ClientTraffic{InboundId: 2, Email: "u247"}).Error; err != nil {
		t.Fatal(err)
	}
	if _, _, err = s.ImportClients(1, batch); err == nil {
		t.Fatal("expected conflicting counter")
	}
	var count int64
	db.Model(&xray.ClientTraffic{}).Where("email = ?", "u1").Count(&count)
	if count != 0 {
		t.Fatal("partial batch")
	}
	db.Where("email = ?", "u247").Delete(&xray.ClientTraffic{})
	result, _, err = s.ImportClients(1, batch)
	if err != nil || result.Changed != 250 || result.RowErrors[1] != "invalid email" || result.RowErrors[2] != "missing credential" {
		t.Fatal(result, err)
	}
	var last xray.ClientTraffic
	if err := db.Where("email = ?", "u249").First(&last).Error; err != nil || last.Up != 249 {
		t.Fatal(last, err)
	}

}
