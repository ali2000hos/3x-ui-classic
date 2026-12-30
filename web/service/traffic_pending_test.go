package service

import (
	"encoding/json"
	"fmt"
	"path/filepath"
	"testing"
	"time"

	"github.com/mhsanaei/3x-ui/v2/database"
	"github.com/mhsanaei/3x-ui/v2/database/model"
	"github.com/mhsanaei/3x-ui/v2/xray"
)

func TestTrafficKeptWhenTheWriteFails(t *testing.T) {
	if err := database.InitDB(filepath.Join(t.TempDir(), "x.db")); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { database.CloseDB(); pendingTraffic = trafficSample{} })
	db := database.GetDB()
	db.Create(&model.Inbound{Id: 1, Port: 1, Tag: "a", Settings: `{}`})
	s := &InboundService{}
	sample := func() []*xray.Traffic { return []*xray.Traffic{{IsInbound: true, Tag: "a", Up: 3, Down: 4}} }

	db.Exec("CREATE TRIGGER full BEFORE UPDATE ON inbounds BEGIN SELECT RAISE(ABORT, 'disk full'); END")
	if _, _, err := s.AddTraffic(sample(), nil); err == nil {
		t.Fatal("the failed write was not reported")
	}
	db.Exec("DROP TRIGGER full")
	if _, _, err := s.AddTraffic(sample(), nil); err != nil {
		t.Fatal(err)
	}
	var inbound model.Inbound
	db.First(&inbound, 1)
	if inbound.Up != 6 || inbound.Down != 8 {
		t.Fatal("kept:", inbound.Up, inbound.Down)
	}

	// the panel stops with a failed sample and no core left to give another one
	db.Exec("CREATE TRIGGER full BEFORE UPDATE ON inbounds BEGIN SELECT RAISE(ABORT, 'disk full'); END")
	_, _, _ = s.AddTraffic(sample(), nil)
	db.Exec("DROP TRIGGER full")
	SaveSidecarTraffic()
	if db.First(&inbound, 1); inbound.Up != 9 || inbound.Down != 12 {
		t.Fatal("lost at the stop:", inbound.Up, inbound.Down)
	}
}

// One row takes 18 of SQLite's 32766 bind variables, so 1821 clients do not fit in one statement.
func TestTrafficOfManyClients(t *testing.T) {
	if err := database.InitDB(filepath.Join(t.TempDir(), "x.db")); err != nil {
		t.Fatal(err)
	}
	old := p
	p = nil
	t.Cleanup(func() { database.CloseDB(); pendingTraffic = trafficSample{}; p = old })
	db := database.GetDB()
	const many = 2000
	past := time.Now().Add(-time.Hour).UnixMilli()
	var clients []map[string]any
	var rows []xray.ClientTraffic
	var sample []*xray.ClientTraffic
	for i := range 2 * many { // the first half has a quota of 5 bytes, the second renews
		email := fmt.Sprint("user", i)
		row := xray.ClientTraffic{InboundId: 1, Email: email, Enable: true, Total: 5}
		if i >= many {
			row.Total, row.Reset, row.ExpiryTime = 0, 1, past
		}
		clients = append(clients, map[string]any{"email": email, "enable": true})
		rows = append(rows, row)
		sample = append(sample, &xray.ClientTraffic{Email: email, Up: 3, Down: 4})
	}
	settings, _ := json.Marshal(map[string]any{"clients": clients})
	db.Create(&model.Inbound{Id: 1, Port: 1, Tag: "a", Enable: true, Protocol: model.VLESS, Settings: string(settings)})
	if err := db.CreateInBatches(&rows, 500).Error; err != nil {
		t.Fatal(err)
	}
	if _, disabled, err := (&InboundService{}).AddTraffic(nil, sample); err != nil || disabled.Count != many {
		t.Fatal("disabled:", disabled.Count, err)
	}
	var spent, renewed int64
	db.Model(xray.ClientTraffic{}).Where("up = 3 and down = 4 and all_time = 7 and not enable").Count(&spent)
	db.Model(xray.ClientTraffic{}).Where("up = 0 and down = 0 and all_time = 7 and enable and expiry_time > ?", past).Count(&renewed)
	if spent != many || renewed != many {
		t.Fatal("spent:", spent, "renewed:", renewed)
	}
}

// A core that does not run the inbound cannot remove it: that must not restart Xray.
func TestExpiryOutsideXrayDoesNotRestartIt(t *testing.T) {
	if err := database.InitDB(filepath.Join(t.TempDir(), "x.db")); err != nil {
		t.Fatal(err)
	}
	old := p
	p = xray.NewProcess(&xray.Config{}) // never started: live API calls just fail
	t.Cleanup(func() { database.CloseDB(); p = old })
	db := database.GetDB()
	s := &InboundService{}
	for i, c := range []struct {
		protocol model.Protocol
		restart  bool
	}{{model.VLESS, true}, {model.AmneziaWG, true}, {model.TrustTunnel, false}, {model.Mieru, false}, {model.SingBox, false}, {model.MTProto, false}} {
		in := model.Inbound{Port: 1 + i, Tag: string(c.protocol), Enable: true, Protocol: c.protocol, ExpiryTime: 1, Settings: `{"clients":[]}`}
		if err := db.Create(&in).Error; err != nil {
			t.Fatal(err)
		}
		if restart, count, err := s.disableInvalidInbounds(db); restart != c.restart || count != 1 || err != nil {
			t.Error("expired", c.protocol, restart, count, err)
		}
		if c.protocol == model.SingBox || c.protocol == model.Mieru {
			continue // deleting these needs the core manager
		}
		db.Model(&in).Update("enable", true)
		if restart, err := s.DelInbound(in.Id); restart != c.restart || err != nil {
			t.Error("deleted", c.protocol, restart, err)
		}
	}
}

func accountingDB(t *testing.T, settings string, rows ...xray.ClientTraffic) {
	if err := database.InitDB(filepath.Join(t.TempDir(), "x.db")); err != nil {
		t.Fatal(err)
	}
	old := p
	p = nil
	t.Cleanup(func() { database.CloseDB(); pendingTraffic = trafficSample{}; p = old })
	db := database.GetDB()
	db.Create(&model.Inbound{Id: 1, Port: 1, Tag: "a", Enable: true, Protocol: model.VLESS, Settings: settings})
	if err := db.Create(&rows).Error; err != nil {
		t.Fatal(err)
	}
}

func trafficOf(email string) (row xray.ClientTraffic) {
	database.GetDB().Where("email = ?", email).First(&row)
	return
}

// The core reports every counter it once created, also at zero. The stored expiry may be missing.
func TestExpiryStartsAtFirstByte(t *testing.T) {
	accountingDB(t, `{"clients":[{"email":"w"}]}`, xray.ClientTraffic{InboundId: 1, Email: "w", Enable: true, ExpiryTime: -86400000})
	s := &InboundService{}
	if _, _, err := s.AddTraffic(nil, []*xray.ClientTraffic{{Email: "w"}}); err != nil || trafficOf("w").ExpiryTime != -86400000 {
		t.Fatal("started without use:", trafficOf("w").ExpiryTime, err)
	}
	if _, _, err := s.AddTraffic(nil, []*xray.ClientTraffic{{Email: "w", Up: 1}, {Email: "w", Down: 2}}); err != nil {
		t.Fatal(err)
	}
	row := trafficOf("w")
	if left := row.ExpiryTime - time.Now().UnixMilli(); left < 86000000 || left > 86400000 || row.Up != 1 || row.Down != 2 {
		t.Fatal("first use:", left, row.Up, row.Down)
	}
}

// A renewal that cannot be written leaves nothing behind and does not stop quotas.
func TestFailedRenewalDoesNotStopQuotas(t *testing.T) {
	past := time.Now().Add(-time.Hour).UnixMilli()
	accountingDB(t, fmt.Sprintf(`{"clients":[{"email":"r","enable":true,"expiryTime":%d},{"email":"q","enable":true}]}`, past),
		xray.ClientTraffic{InboundId: 1, Email: "r", Enable: true, Reset: 30, ExpiryTime: past},
		xray.ClientTraffic{InboundId: 1, Email: "q", Enable: true, Total: 100, Up: 90})
	db := database.GetDB()
	db.Exec("CREATE TRIGGER full BEFORE UPDATE ON client_traffics WHEN NEW.expiry_time > OLD.expiry_time BEGIN SELECT RAISE(ABORT, 'disk full'); END")
	s := &InboundService{}
	if _, disabled, err := s.AddTraffic(nil, []*xray.ClientTraffic{{Email: "q", Up: 10}}); err == nil || disabled.Count == 0 {
		t.Fatal("failure not reported or quota not applied:", disabled.Count, err)
	}
	if q := trafficOf("q"); q.Up != 100 || q.Enable {
		t.Fatal("quota:", q.Up, q.Enable)
	}
	var in model.Inbound
	db.First(&in, 1)
	if clients, _ := s.GetClients(&in); clients[0].ExpiryTime != past {
		t.Fatal("half renewed")
	}
	db.Exec("DROP TRIGGER full")
	if _, _, err := s.AddTraffic(nil, nil); err != nil {
		t.Fatal(err)
	}
	if r := trafficOf("r"); !r.Enable || r.ExpiryTime <= time.Now().UnixMilli() {
		t.Fatal("not renewed afterwards:", r)
	}
}

// Kept traffic belongs to the period before a reset, and a commit that fails keeps the sample.
func TestKeptTrafficIsSettledBeforeAReset(t *testing.T) {
	accountingDB(t, `{"clients":[{"email":"a","enable":true}]}`, xray.ClientTraffic{InboundId: 1, Email: "a", Enable: true})
	db := database.GetDB()
	s := &InboundService{}
	sample := func() ([]*xray.Traffic, []*xray.ClientTraffic) {
		return []*xray.Traffic{{IsInbound: true, Tag: "a", Up: 5}, {IsOutbound: true, Tag: "direct", Up: 5}}, []*xray.ClientTraffic{{Email: "a", Up: 5}}
	}
	db.Exec("CREATE TABLE parent (id INTEGER PRIMARY KEY)")
	db.Exec("CREATE TABLE broken (id INTEGER REFERENCES parent(id) DEFERRABLE INITIALLY DEFERRED)")
	db.Exec("PRAGMA foreign_keys = ON")
	db.Exec("CREATE TRIGGER late AFTER UPDATE ON client_traffics BEGIN INSERT INTO broken VALUES (7); END")
	if _, _, err := s.AddTraffic(sample()); err == nil {
		t.Fatal("the failed commit was reported as success")
	}
	if err := s.ResetClientTrafficByEmail("a"); err == nil {
		t.Fatal("reset while earlier traffic cannot be stored")
	}
	db.Exec("DROP TRIGGER late")
	if err := s.ResetClientTrafficByEmail("a"); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.AddTraffic(nil, nil); err != nil {
		t.Fatal(err)
	}
	var out model.OutboundTraffics
	db.Where("tag = ?", "direct").First(&out)
	if a := trafficOf("a"); a.Up != 0 || a.AllTime != 5 || out.Up != 5 {
		t.Fatal("after the reset:", a.Up, a.AllTime, "outbound:", out.Up)
	}
}
