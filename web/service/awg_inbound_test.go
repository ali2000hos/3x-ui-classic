package service

import (
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mhsanaei/3x-ui/v2/database"
	"github.com/mhsanaei/3x-ui/v2/database/model"
	"github.com/mhsanaei/3x-ui/v2/internal/amneziawg"
	"github.com/mhsanaei/3x-ui/v2/xray"
)

func TestAWGRelayActiveUsers(t *testing.T) {
	if err := database.InitDB(filepath.Join(t.TempDir(), "x.db")); err != nil {
		t.Fatal(err)
	}
	defer database.CloseDB()
	raw := `{"server":{"subnetIp":"10.8.2.0","subnetCidr":24},"clients":[{"email":"on","enable":true},{"email":"depleted","enable":true},{"email":"off","enable":false}]}`
	settings, err := prepareAWG("", raw)
	if err != nil {
		t.Fatal(err)
	}
	ib := &model.Inbound{Id: 42, Protocol: model.AmneziaWG, Tag: "awg", Enable: true, Port: 23456, Settings: settings, ClientStats: []xray.ClientTraffic{{Email: "DEPLETED", Enable: false}}}
	relay, desired, err := awgInbound(ib)
	if err != nil {
		t.Fatal(err)
	}
	if desired == nil || len(desired.Instance.Peers) != 1 || desired.Instance.Peers[0].Email != "on" || desired.Instance.Peers[0].AllowedIPs[0] != "10.8.2.2/32" {
		t.Fatal("wrong peer set")
	}
	if relay == nil || relay.Tag != "awg" || relay.Port != desired.RelayPort || string(relay.Listen) != `"127.0.0.1"` || strings.Contains(string(relay.Settings), "depleted") {
		t.Fatal("invalid SOCKS relay")
	}
	ib.ClientStats = append(ib.ClientStats, xray.ClientTraffic{Email: "on"})
	if relay, desired, err = awgInbound(ib); err != nil || relay != nil || desired != nil {
		t.Fatal("no active peers must stop the relay")
	}
	var current, updated amneziawg.InboundSettings
	if err = json.Unmarshal([]byte(settings), &current); err != nil {
		t.Fatal(err)
	}
	edited, err := prepareAWG(settings, raw)
	if err != nil {
		t.Fatal(err)
	}
	if err = json.Unmarshal([]byte(edited), &updated); err != nil {
		t.Fatal(err)
	}
	if *updated.Server != *current.Server || updated.Clients[0].PublicKey != current.Clients[0].PublicKey {
		t.Fatal("editing changed server or peer identity")
	}
	for _, bad := range []string{"192.168.1.2/32", "10.8.2.1/32", "10.8.2.2/24", "10.8.2.255/32", "10.8.2.3/32"} {
		updated.Clients[0].AllowedIPs = []string{bad}
		b, _ := json.Marshal(updated)
		if checkAWG(string(b)) == nil {
			t.Errorf("accepted %q", bad)
		}
	}
}
