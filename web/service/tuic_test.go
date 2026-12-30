package service

import (
	"encoding/json"
	"fmt"
	"github.com/mhsanaei/3x-ui/v2/database"
	"github.com/mhsanaei/3x-ui/v2/database/model"
	"github.com/mhsanaei/3x-ui/v2/tuic"
	"github.com/mhsanaei/3x-ui/v2/xray"
	"path/filepath"
	"strings"
	"testing"
)

func tuicSettings(cert, key string, emails ...string) string {
	clients := []map[string]any{}
	for i, email := range emails {
		clients = append(clients, map[string]any{"email": email, "id": fmt.Sprintf("bd01b06a-f7ce-4a43-8734-ad4c43c4%04d", i), "password": "p"})
	}
	raw, _ := json.Marshal(map[string]any{"certificate": cert, "private_key": key, "clients": clients})
	return string(raw)
}

func TestReconcileTUIC(t *testing.T) {
	if err := database.InitDB(filepath.Join(t.TempDir(), "tuic.db")); err != nil {
		t.Fatal(err)
	}
	defer database.CloseDB()
	_, _, cert, key := writeTestPair(t, t.TempDir(), "example.org")
	in := &model.Inbound{Enable: true, Protocol: model.TUIC, Listen: "127.0.0.1", Tag: "tuic", Settings: tuicSettings(cert, key, "kept", "expired"),
		ClientStats: []xray.ClientTraffic{{Email: "kept", Enable: true}, {Email: "expired", Enable: true}}}
	if err := database.GetDB().Create(in).Error; err != nil {
		t.Fatal(err)
	}
	OpenTUIC()
	defer StopTUIC()
	ReconcileTUIC()
	manager := tuic.GetManager()
	if !manager.HasClient("kept") || !manager.HasClient("expired") {
		t.Fatal("the listener did not start")
	}

	database.GetDB().Model(xray.ClientTraffic{}).Where("email = ?", "expired").Update("enable", false)
	manager.AddTestTraffic(in.Id, "kept", 1, 2)
	ReconcileTUIC()
	if !manager.HasClient("kept") || manager.HasClient("expired") {
		t.Error("an expired client kept its access")
	}
	// Xray bills these clients: what the listener counted itself must not pile up
	if left := manager.CollectClientTraffic(); len(left) != 0 {
		t.Error("undrained native counters:", left)
	}
}

func TestTUICCertificateCheckedOnSave(t *testing.T) {
	_, _, cert, key := writeTestPair(t, t.TempDir(), "example.org")
	_, _, _, otherKey := writeTestPair(t, t.TempDir(), "example.org")
	inbound := func(settings string) *model.Inbound { return &model.Inbound{Protocol: model.TUIC, Settings: settings} }
	good, bad := inbound(tuicSettings(cert, key, "a")), inbound(tuicSettings(cert, otherKey, "a"))
	long := inbound(strings.Replace(good.Settings, "{", `{"max_idle_time":86401,`, 1))
	for _, broken := range []*model.Inbound{bad, long, inbound(tuicSettings("/missing.pem", "/missing.key", "a"))} {
		if checkTUICServer(nil, broken) == nil || checkTUICServer(good, broken) == nil {
			t.Error("the listener could not start with these settings, yet they were accepted")
		}
	}
	if err := checkTUICServer(good, good); err != nil {
		t.Error(err)
	}
	if err := checkTUICServer(bad, bad); err != nil {
		t.Error("an inbound that was broken before must stay editable:", err)
	}
}

func TestTUICRelayConfiguration(t *testing.T) {
	if err := database.InitDB(filepath.Join(t.TempDir(), "x.db")); err != nil {
		t.Fatal(err)
	}
	defer database.CloseDB()
	in := model.Inbound{Id: 2, Tag: "tuic-test", Protocol: model.TUIC, Port: 443, Settings: `{"certificate":"cert.pem","private_key":"key.pem","clients":[{"email":"enabled","id":"bd01b06a-f7ce-4a43-8734-ad4c43c442f1","password":"one-secret"},{"email":"disabled","id":"bd01b06a-f7ce-4a43-8734-ad4c43c442f2","password":"two-secret","enable":false}]}`}
	if err := checkTUIC(in.Settings); err != nil {
		t.Fatal(err)
	}
	if err := checkTUIC(strings.Replace(in.Settings, "one-secret", "", 1)); err == nil {
		t.Fatal("empty password accepted")
	}
	cfg, err := generatedInbound(in, true)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Protocol != "trojan" || string(cfg.Listen) != `"127.0.0.1"` || cfg.Port != tuic.RelayPortForInbound(in.Id) || cfg.Tag != in.Tag {
		t.Fatal("wrong relay")
	}
	settings := string(cfg.Settings)
	if !strings.Contains(settings, tuic.RelayPassword("enabled")) || strings.Contains(settings, "disabled") || strings.Contains(settings, "one-secret") {
		t.Fatal("wrong relay clients")
	}
}
