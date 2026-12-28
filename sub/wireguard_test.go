package sub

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
)

func TestWireguardSubscription(t *testing.T) {
	logger.InitLogger(logging.ERROR)
	if err := database.InitDB(filepath.Join(t.TempDir(), "x-ui.db")); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { database.CloseDB() })
	in := &model.Inbound{UserId: 1, Port: 51820, Enable: true, Protocol: model.WireGuard, Tag: "wg", Remark: "wg",
		Settings: `{"mtu":1380,"secretKey":"yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=","peers":[],"clients":[{"id":"1","email":"a","subId":"s","enable":true,
			"privateKey":"gI6EdUSYvn8ugXOt8QQD6Yc+JyiZxIhp3GInSWRfWGE=","publicKey":"HIgo9xNzJMWLKASShiTqIybxZ0U3wGLiUeJ1PKf8ykw=",
			"allowedIPs":["10.0.0.2/32"],"preSharedKey":"31aIhAPwktDGpH4JDhA8GNvjFXEf/a6+UaQRyOAiyfM="}]}`}
	if err := database.GetDB().Create(in).Error; err != nil {
		t.Fatal(err)
	}

	links, _, _, err := NewSubService(false, "-ieo").GetSubs("s", "vpn.example")
	if err != nil || len(links) != 1 {
		t.Fatal(err, links)
	}
	for _, part := range []string{"wireguard://gI6EdUSYvn8ugXOt8QQD6Yc+JyiZxIhp3GInSWRfWGE=@vpn.example:51820?",
		"address=10.0.0.2%2F32", "mtu=1380", "publickey=", "presharedkey="} {
		if !strings.Contains(links[0], part) {
			t.Error("link lacks", part, links[0])
		}
	}

	text, _, err := NewSubJsonService("", "", "", "", NewSubService(false, "-ieo")).GetJson("s", "vpn.example")
	if err != nil {
		t.Fatal(err)
	}
	var config struct{ Outbounds []conf.OutboundDetourConfig }
	if err := json.Unmarshal([]byte(text), &config); err != nil {
		t.Fatal(err, text)
	}
	if config.Outbounds[0].Protocol != "wireguard" {
		t.Fatal(text)
	}
	if _, err := config.Outbounds[0].Build(); err != nil {
		t.Fatal("the core refuses:", err, text)
	}

	yaml, _, err := NewSubClashService(NewSubService(false, "-ieo")).GetClash("s", "vpn.example")
	if err != nil {
		t.Fatal(err)
	}
	for _, part := range []string{"type: wireguard", "ip: 10.0.0.2", "private-key:", "public-key:", "pre-shared-key:"} {
		if !strings.Contains(yaml, part) {
			t.Error("clash lacks", part, yaml)
		}
	}
}
