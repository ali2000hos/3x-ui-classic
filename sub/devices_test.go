package sub

import (
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mhsanaei/3x-ui/v2/database"
	"github.com/mhsanaei/3x-ui/v2/database/model"
	"github.com/mhsanaei/3x-ui/v2/web/service"
	"github.com/mhsanaei/3x-ui/v2/xray"

	"github.com/gin-gonic/gin"
)

func TestDeviceLimit(t *testing.T) {
	if err := database.InitDB(filepath.Join(t.TempDir(), "x.db")); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { database.CloseDB() })
	db := database.GetDB()
	db.Create(&model.Inbound{Protocol: model.VLESS, Enable: true, Tag: "in", Port: 443,
		Settings: `{"clients":[{"email":"a","subId":"s1","enable":true}]}`, StreamSettings: `{"network":"tcp"}`})
	db.Create(&xray.ClientTraffic{Email: "a", Enable: true})
	extras := &service.ClientExtrasService{}

	gin.SetMode(gin.TestMode)
	a := &SUBController{subJsonService: NewSubJsonService("", "", "", "", NewSubService(false, "-ieo"))}
	ask := func(format deviceFormat, hwid string) (bool, *httptest.ResponseRecorder) {
		w := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(w)
		c.Request = httptest.NewRequest(http.MethodGet, "/sub/s1", nil)
		c.Request.Header.Set("X-HWID", hwid)
		c.Params = gin.Params{{Key: "subid", Value: "s1"}}
		return a.admitDevice(c, format), w
	}
	devices := func() *service.ClientDevices {
		result, err := extras.Devices("a")
		if err != nil {
			t.Fatal(err)
		}
		return result
	}

	// without a limit nothing changes and nothing is recorded
	if ok, w := ask(deviceLinks, "device-1"); !ok || len(w.Header()) != 0 || len(devices().Devices) != 0 {
		t.Fatal(ok, w.Header())
	}

	if err := extras.SetDeviceLimit("a", 1); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ {
		if ok, _ := ask(deviceLinks, "device-1"); !ok {
			t.Fatal("the registered device was refused")
		}
	}
	for format, mark := range map[deviceFormat]string{deviceLinks: "#Device%20limit", deviceJSON: "Device limit reached", deviceClash: "proxies:"} {
		ok, w := ask(format, "device-2")
		if ok || w.Code != 200 || !strings.Contains(w.Body.String(), mark) {
			t.Fatal(format, ok, w.Code, w.Body.String())
		}
	}
	if ok, w := ask(deviceLinks, ""); ok || w.Header().Get("X-Hwid-Not-Supported") != "true" {
		t.Fatal("a request without a device id was let in")
	}
	if got := devices(); got.Limit != 1 || len(got.Devices) != 1 {
		t.Fatal(got)
	}

	// a blocked device stays out and needs a free place to come back
	first := devices().Devices[0].Id
	if err := extras.ManageDevice("a", first, "block"); err != nil {
		t.Fatal(err)
	}
	if ok, _ := ask(deviceLinks, "device-1"); ok {
		t.Fatal("a blocked device was let in")
	}
	if ok, _ := ask(deviceLinks, "device-2"); !ok {
		t.Fatal("the freed place was not given out")
	}
	if extras.ManageDevice("a", first, "unblock") == nil || extras.ManageDevice("a", first, "delete") == nil {
		t.Fatal("unblocked past the limit, or removed a block")
	}
	if err := extras.ManageDevice("a", 0, "clear"); err != nil || len(devices().Devices) != 1 {
		t.Fatal(err, devices())
	}
	if err := extras.ManageDevice("a", first, "unblock"); err != nil {
		t.Fatal(err)
	}

	// the limit goes with the client through a rename and dies with it
	inbounds := &service.InboundService{}
	if err := inbounds.DelClientStat(db, "a"); err != nil {
		t.Fatal(err)
	}
	if restricted, err := extras.DevicesRestricted("s1"); err != nil || restricted {
		t.Fatal(restricted, err)
	}
}
