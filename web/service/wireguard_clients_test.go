package service

import (
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"

	"github.com/op/go-logging"
	"github.com/xtls/xray-core/infra/conf"

	"github.com/mhsanaei/3x-ui/v2/database"
	"github.com/mhsanaei/3x-ui/v2/database/model"
	"github.com/mhsanaei/3x-ui/v2/logger"
	"github.com/mhsanaei/3x-ui/v2/xray"
)

const wgPeerSettings = `{"mtu":1420,"secretKey":"yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=",
	"peers":[{"privateKey":"x","publicKey":"xTIBA5rboUvnH4htodjb6e697QjLERt1NAB4mZqp8Dg=","allowedIPs":["10.0.0.2/32"]}]}`

func TestWireguardClients(t *testing.T) {
	if err := database.InitDB(filepath.Join(t.TempDir(), "x.db")); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { database.CloseDB() })
	logger.InitLogger(logging.CRITICAL)
	old := p
	p = xray.NewProcess(&xray.Config{}) // never started: live API calls just fail
	t.Cleanup(func() { p = old })
	s := &InboundService{}

	inbound := &model.Inbound{UserId: 1, Port: 51001, Enable: true, Protocol: model.WireGuard, Tag: "wg", Settings: wgPeerSettings}
	if _, _, err := s.AddInbound(inbound); err != nil {
		t.Fatal(err)
	}
	if inbound.Settings != wgPeerSettings {
		t.Fatal("an inbound without clients was rewritten:", inbound.Settings)
	}
	load := func() (model.Inbound, []model.Client) {
		var stored model.Inbound
		if err := database.GetDB().Preload("ClientStats").First(&stored, inbound.Id).Error; err != nil {
			t.Fatal(err)
		}
		clients, _ := s.GetClients(&stored)
		return stored, clients
	}
	peers := func() []map[string]any {
		stored, _ := load()
		generated, err := generatedInbound(stored, true)
		if err != nil {
			t.Fatal(err)
		}
		var config conf.WireGuardConfig
		if err := json.Unmarshal(generated.Settings, &config); err != nil {
			t.Fatal(err)
		}
		if _, err := config.Build(); err != nil {
			t.Fatal("the core refuses:", err, string(generated.Settings))
		}
		var settings struct{ Peers []map[string]any }
		json.Unmarshal(generated.Settings, &settings)
		if strings.Contains(string(generated.Settings), `"clients"`) {
			t.Fatal("clients reached the core:", string(generated.Settings))
		}
		return settings.Peers
	}
	add := func(client string) error {
		_, err := s.AddInboundClient(&model.Inbound{Id: inbound.Id, Settings: `{"clients":[` + client + `]}`})
		return err
	}

	if err := add(`{"email":"a","enable":true,"totalGB":100}`); err == nil {
		t.Fatal("a client without id was accepted")
	}
	if err := add(`{"id":"1","email":"a","enable":true,"totalGB":100,"keepAlive":25}`); err != nil {
		t.Fatal(err)
	}
	_, clients := load()
	a := clients[0]
	if a.PrivateKey == "" || a.PublicKey == "" || len(a.AllowedIPs) != 1 || a.AllowedIPs[0] != "10.0.0.3/32" {
		t.Fatalf("not filled: %+v", a)
	}
	got := peers()
	if len(got) != 2 || got[1]["email"] != "a" || got[1]["publicKey"] != a.PublicKey || got[1]["keepAlive"] != float64(25) {
		t.Fatal("peers:", got)
	}
	for name, client := range map[string]string{
		"address of a peer":   `{"id":"2","email":"b","allowedIPs":["10.0.0.2"]}`,
		"address of a client": `{"id":"2","email":"b","allowedIPs":["10.0.0.0/24"]}`,
		"default route":       `{"id":"2","email":"b","allowedIPs":["0.0.0.0/0"]}`,
		"key twice":           `{"id":"2","email":"b","publicKey":"` + a.PublicKey + `"}`,
		"broken key":          `{"id":"2","email":"b","publicKey":"abc"}`,
	} {
		if err := add(client); err == nil {
			t.Error("accepted:", name)
		}
	}

	// an edit that leaves the keys out keeps them
	if _, err := s.UpdateInboundClient(&model.Inbound{Id: inbound.Id, Settings: `{"clients":[{"id":"1","email":"a","enable":false,"comment":"c"}]}`}, "1"); err != nil {
		t.Fatal(err)
	}
	_, clients = load()
	if clients[0].PrivateKey != a.PrivateKey || clients[0].AllowedIPs[0] != a.AllowedIPs[0] || clients[0].KeepAlive != 25 {
		t.Fatalf("lost: %+v", clients[0])
	}
	if len(peers()) != 1 {
		t.Fatal("a disabled client is served")
	}

	// so does saving the inbound itself
	stored, _ := load()
	edit := stored
	edit.Settings = strings.Replace(stored.Settings, `"enable": false`, `"enable": true`, 1)
	if _, _, err := s.UpdateInbound(&edit); err != nil {
		t.Fatal(err)
	}
	if _, clients = load(); clients[0].PublicKey != a.PublicKey {
		t.Fatal("keys changed on save")
	}

	// a used-up client leaves the config
	database.GetDB().Model(xray.ClientTraffic{}).Where("email = ?", "a").Updates(map[string]any{"total": 1, "up": 2})
	if _, _, err := s.disableInvalidClients(database.GetDB()); err != nil {
		t.Fatal(err)
	}
	if len(peers()) != 1 {
		t.Fatal("a used-up client is served")
	}

	// the last client may go: the peers stay
	if _, err := s.DelInboundClient(inbound.Id, "1"); err != nil {
		t.Fatal(err)
	}
	if _, clients = load(); len(clients) != 0 || len(peers()) != 1 {
		t.Fatal("after delete:", clients)
	}
	// and deleting depleted clients must not delete the inbound
	if err := add(`{"id":"3","email":"d","enable":true,"expiryTime":1}`); err != nil {
		t.Fatal(err)
	}
	if err := s.DelDepletedClients(inbound.Id); err != nil {
		t.Fatal(err)
	}
	if _, clients = load(); len(clients) != 0 || len(peers()) != 1 {
		t.Fatal("after depleted:", clients)
	}
}

func TestWireguardKeyPair(t *testing.T) {
	a, b := map[string]any{}, map[string]any{}
	for _, client := range []map[string]any{a, b} {
		if _, err := wireguardKeys(client); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := wireguardKeys(a); err != nil {
		t.Fatal(err)
	}
	a["publicKey"] = b["publicKey"]
	if _, err := wireguardKeys(a); err == nil {
		t.Fatal("accepted a private key with another client's public key")
	}
	delete(a, "privateKey")
	if _, err := wireguardKeys(a); err != nil {
		t.Fatal("public-only client:", err)
	}
	if _, err := prepareWireguard("", `{"clients":[{"email":[]}]}`); err == nil {
		t.Fatal("invalid email accepted")
	}
}
