package service

import (
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mhsanaei/3x-ui/v2/coremgr"
	"github.com/mhsanaei/3x-ui/v2/database"
	"github.com/mhsanaei/3x-ui/v2/database/model"
	"github.com/mhsanaei/3x-ui/v2/xray"
)

func TestPanelOverview(t *testing.T) {
	if e := database.InitDB(filepath.Join(t.TempDir(), "panel.db")); e != nil {
		t.Fatal(e)
	}
	defer database.CloseDB()
	db := database.GetDB()
	now := time.Now()
	for _, v := range []any{
		&model.Inbound{Id: 1, UserId: 2, Enable: true, Tag: "a", Port: 12345},
		&model.Inbound{Id: 2, UserId: 3, Enable: true, Tag: "b", Port: 12346},
		&xray.ClientTraffic{InboundId: 1, Email: "private", Total: 100, Up: 65},
		&xray.ClientTraffic{InboundId: 1, Email: "expired", ExpiryTime: now.UnixMilli() - 1},
		&xray.ClientTraffic{InboundId: 2, Email: "other", Total: 100, Up: 100},
		&model.ProtocolHour{Hour: now.Unix() / 3600, UserID: 2, Bytes: 42},
		&model.ProtocolHour{Hour: now.Unix()/3600 - 24, UserID: 2, Bytes: 999},
		&model.ProtocolHour{Hour: now.Unix() / 3600, UserID: 3, Bytes: 99},
	} {
		if e := db.Create(v).Error; e != nil {
			t.Fatal(e)
		}
	}
	var s SettingService
	if e := s.setInt("trafficDiff", 1); e != nil {
		t.Fatal(e)
	}
	o, e := PanelOverview(2)
	if e != nil || o.Clients != 2 || o.Expired != 1 || o.NearLimit != 1 || o.Inbounds != 1 || o.Traffic24h != 42 {
		t.Fatal(o, e)
	}
	o.countInstances(coremgr.Snapshot{Cores: []coremgr.Catalog{{Kind: "aether", Versions: []string{"2", "1"}}}, Instances: []coremgr.State{
		{Instance: coremgr.Instance{Kind: "aether", Version: "1"}, Running: true},
		{Instance: coremgr.Instance{Kind: "tor", Enabled: true}},
		{Instance: coremgr.Instance{Kind: "firefox", Enabled: true}},
	}, Maintenance: map[string]bool{"firefox": true}})
	if o.Running != 1 || o.Failed != 1 || o.Stopped != 1 || o.Updates != 1 || o.VPNRunning != 1 || o.VPN != 2 {
		t.Fatal(o)
	}
	if e := s.setString("xrayTemplateConfig", `{"outbounds":[{"tag":"https://example.test?private"},{"tag":"direct","settings":{"password":"private"}}]}`); e != nil {
		t.Fatal(e)
	}
	// one person: two inbounds under one subscription, a second subscription joined by an account
	for _, v := range []any{
		&model.Inbound{Id: 3, UserId: 4, Enable: true, Tag: "c", Port: 12347, Settings: `{"clients":[{"email":"ali","subId":"s1"},{"email":"sara","subId":"s3"},{"email":"nosub"}]}`},
		&model.Inbound{Id: 4, UserId: 4, Enable: true, Tag: "d", Port: 12348, Settings: `{"clients":[{"email":"ali_4","subId":"s1"},{"email":"ali-tv","subId":"s2"},{"email":"sara_4","subId":"s3","limitIp":"x"}]}`},
		&xray.ClientTraffic{Id: 31, InboundId: 3, Email: "ali", ExpiryTime: 1},
		&xray.ClientTraffic{Id: 32, InboundId: 3, Email: "sara", ExpiryTime: 1},
		&xray.ClientTraffic{Id: 33, InboundId: 3, Email: "nosub"},
		&xray.ClientTraffic{Id: 41, InboundId: 4, Email: "ali_4", ExpiryTime: 1},
		&xray.ClientTraffic{Id: 42, InboundId: 4, Email: "ali-tv"},
		&xray.ClientTraffic{Id: 43, InboundId: 4, Email: "sara_4", Total: 100, Up: 65},
		&model.AccountMember{TrafficID: 41, AccountID: 7, InboundID: 4},
		&model.AccountMember{TrafficID: 42, AccountID: 7, InboundID: 4},
	} {
		if e := db.Create(v).Error; e != nil {
			t.Fatal(e)
		}
	}
	if o, e := PanelOverview(4); e != nil || o.Clients != 3 || o.Expired != 2 || o.NearLimit != 0 {
		t.Fatal(o, e)
	}
	result := PanelNavigation(2)
	b, _ := json.Marshal(result)
	if len(result["outbounds"]) != 1 || result["outbounds"][0].Index != 1 || strings.Contains(string(b), "private") {
		t.Fatal("unsafe labels")
	}
}
