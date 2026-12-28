package sub

import (
	"encoding/base64"
	"path/filepath"
	"strings"
	"testing"

	"github.com/op/go-logging"

	"github.com/mhsanaei/3x-ui/v2/database"
	"github.com/mhsanaei/3x-ui/v2/database/model"
	"github.com/mhsanaei/3x-ui/v2/logger"
)

// Exercise the subscription path: safeLink can silently omit a broken link.
func TestMixedSubscriptionWithMinimalGRPC(t *testing.T) {
	logger.InitLogger(logging.ERROR)
	if err := database.InitDB(filepath.Join(t.TempDir(), "mixed.db")); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { database.CloseDB() })
	rows := []model.Inbound{
		{Protocol: model.VMESS, Tag: "grpc", Port: 443,
			Settings:       `{"clients":[{"email":"g","enable":true,"subId":"mix","id":"11111111-2222-4333-8444-555555555555"}]}`,
			StreamSettings: `{"network":"grpc","grpcSettings":{}}`},
		{Protocol: model.MASQUE, Tag: "masque", Port: 8443,
			Settings:       `{"clients":[{"email":"m","enable":true,"subId":"mix","password":"sample"}]}`,
			StreamSettings: `{"network":"masque","security":"tls","tlsSettings":{"alpn":["h2"]},"masqueSettings":{"path":"/ip"}}`},
		{Protocol: model.AmneziaWG, Tag: "awg", Port: 51820,
			Settings: `{"server":{"privateKey":"server-only","publicKey":"server-public"},"clients":[{"email":"a","enable":true,"subId":"mix","privateKey":"peer-a","allowedIPs":["10.1.2.3/32"]},{"email":"b","enable":true,"subId":"other","privateKey":"peer-b","allowedIPs":["10.1.2.4/32"]}]}`},
	}
	for i := range rows {
		rows[i].UserId, rows[i].Enable = 1, true
		if err := database.GetDB().Create(&rows[i]).Error; err != nil {
			t.Fatal(err)
		}
	}
	links, _, _, err := NewSubService(false, "-ieo").GetSubs("mix", "vpn.example")
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]bool{"vmess": true, "masque": true, "vpn": true}
	for _, link := range links {
		scheme, payload, ok := strings.Cut(link, "://")
		if !ok || !want[scheme] {
			t.Fatal("unexpected or repeated subscription scheme")
		}
		delete(want, scheme)
		if scheme == "vpn" {
			raw, err := base64.RawURLEncoding.DecodeString(payload)
			cfg := string(raw)
			if err != nil || !strings.Contains(cfg, "peer-a") || strings.Contains(cfg, "server-only") || strings.Contains(cfg, "peer-b") {
				t.Fatal("incorrect AmneziaWG key selection")
			}
		}
	}
	if len(want) != 0 {
		t.Fatalf("missing subscription schemes: %v", want)
	}
}
