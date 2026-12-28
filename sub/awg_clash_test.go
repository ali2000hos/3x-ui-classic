package sub

import (
	"errors"
	"path/filepath"
	"strings"
	"testing"

	"github.com/op/go-logging"

	"github.com/mhsanaei/3x-ui/v2/database"
	"github.com/mhsanaei/3x-ui/v2/database/model"
	"github.com/mhsanaei/3x-ui/v2/internal/amneziawg"
	"github.com/mhsanaei/3x-ui/v2/logger"
)

func TestAWGClashSubscription(t *testing.T) {
	logger.InitLogger(logging.ERROR)
	if err := database.InitDB(filepath.Join(t.TempDir(), "panel.db")); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { database.CloseDB() })
	ib := &model.Inbound{UserId: 1, Protocol: model.AmneziaWG, Tag: "awg", Port: 51820, Enable: true, Remark: "awg",
		Settings: `{"server":{"privateKey":"server-secret","publicKey":"server-public","jc":4,"s4":20,"primaryDns":"1.1.1.1","h1":"100-300","i1":"<r 15>","headerProtectionKey":"header-key","randomTrailers":true},"clients":[{"email":"phone","enable":true,"subId":"s","privateKey":"client-key","preSharedKey":"psk","keepAlive":25,"allowedIPs":["10.1.2.3/32"]},{"email":"other","enable":true,"subId":"other","privateKey":"other-key","allowedIPs":["10.1.2.4/32"]}]}`}
	if err := database.GetDB().Create(ib).Error; err != nil {
		t.Fatal(err)
	}
	svc := NewSubClashService(NewSubService(false, "-ieo"))
	yaml, _, err := svc.GetClash("s", "vpn.example")
	if err != nil {
		t.Fatal(err)
	}
	for _, part := range []string{"type: wireguard", "server: vpn.example", "port: 51820", "ip: 10.1.2.3", "private-key: client-key", "public-key: server-public", "pre-shared-key: psk", "persistent-keepalive: 25", "remote-dns-resolve: true", "amnezia-wg-option:", "jc: 4", "s4: 20", "header-protection-key: header-key", "random-trailers: true", "version: 3"} {
		if !strings.Contains(yaml, part) {
			t.Errorf("missing %s in %s", part, yaml)
		}
	}
	if strings.Contains(yaml, "server-secret") || strings.Contains(yaml, "other-key") {
		t.Fatal("unrelated private key in subscription")
	}
	if _, _, err := svc.GetClashLegacy("s", "vpn.example"); !errors.Is(err, errNoLegacyClashProxies) {
		t.Fatalf("legacy Clash: %v", err)
	}
}

func TestAWGClashEndpoints(t *testing.T) {
	svc := NewSubClashService(NewSubService(false, "-ieo"))
	ib := &model.Inbound{Protocol: model.AmneziaWG, Remark: "test", Settings: `{"server":{"publicKey":"s","s4":25,"primaryDns":"dns.example","jc":4}}`, StreamSettings: `{"externalProxy":[{"dest":"one.example","port":501},{"dest":"two.example","port":502}]}`}
	c := model.Client{Email: "c", PrivateKey: "k", AllowedIPs: []string{"10.0.0.2/32"}}
	proxies := svc.getProxies(ib, c, "vpn.example")
	if len(proxies) != 2 || proxies[1]["server"] != "two.example" || proxies[1]["port"] != 502 {
		t.Fatal(proxies)
	}
	for _, proxy := range proxies {
		if proxy["remote-dns-resolve"] != nil || proxy["mtu"] != amneziawg.EffectiveMTU(0, 25) || proxy["amnezia-wg-option"].(map[string]any)["version"] != nil {
			t.Fatal(proxy)
		}
	}
	c.PrivateKey = ""
	if len(svc.getProxies(ib, c, "vpn.example")) != 0 {
		t.Fatal("exported unusable client")
	}
}
