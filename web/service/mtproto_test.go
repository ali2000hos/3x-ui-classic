package service

import (
	"path/filepath"
	"testing"

	"github.com/mhsanaei/3x-ui/v2/database"
	"github.com/mhsanaei/3x-ui/v2/database/model"
	"github.com/mhsanaei/3x-ui/v2/mtproto"
	"github.com/mhsanaei/3x-ui/v2/xray"
)

func TestMTProtoInstancesLeaveOutSpentClients(t *testing.T) {
	if err := database.InitDB(filepath.Join(t.TempDir(), "x.db")); err != nil {
		t.Fatal(err)
	}
	defer database.CloseDB()

	a, b := mtprotoSecretFor(`{"fakeTlsDomain":"example.com"}`), mtprotoSecretFor(`{}`)
	if !mtproto.ValidSecret(a) || !mtproto.ValidSecret(b) || a == b {
		t.Fatal("bad secrets", a, b)
	}
	settings := `{"clients":[{"id":"` + a + `","email":"a","enable":true},{"id":"` + b + `","email":"b","enable":true}]}`
	if err := checkInboundSettings(model.MTProto, "", settings); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{`{"clients":[{"id":"abc"}]}`, `{"routeThroughXray":true,"clients":[]}`} {
		if checkInboundSettings(model.MTProto, "", bad) == nil {
			t.Error("accepted", bad)
		}
	}

	db := database.GetDB()
	inbound := &model.Inbound{Tag: "inbound-443", Port: 443, Enable: true, Protocol: model.MTProto, Settings: settings,
		ClientStats: []xray.ClientTraffic{{Email: "a", Enable: true}, {Email: "b", Enable: false}}}
	if err := db.Create(inbound).Error; err != nil {
		t.Fatal(err)
	}
	instances, err := mtprotoInstances()
	if err != nil || len(instances) != 1 || len(instances[0].Secrets) != 1 || instances[0].Secrets["a"] != a {
		t.Fatalf("%+v %v", instances, err)
	}
	if err := db.Model(inbound).Update("enable", false).Error; err != nil {
		t.Fatal(err)
	}
	if instances, _ := mtprotoInstances(); len(instances) != 0 {
		t.Fatalf("a disabled inbound still runs: %+v", instances)
	}
}
