package sub

import (
	"html/template"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/op/go-logging"

	"github.com/mhsanaei/3x-ui/v2/database"
	"github.com/mhsanaei/3x-ui/v2/database/model"
	"github.com/mhsanaei/3x-ui/v2/logger"
	"github.com/mhsanaei/3x-ui/v2/xray"
)

// testDB holds one subscription "s" with a VMess and a Trojan client.
func testDB(t *testing.T) {
	t.Helper()
	logger.InitLogger(logging.ERROR)
	if err := database.InitDB(filepath.Join(t.TempDir(), "x-ui.db")); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { database.CloseDB() })
	for i, in := range []struct {
		protocol model.Protocol
		client   string
	}{
		{"vmess", `"email":"a","id":"` + testUUID + `","security":"auto"`},
		{"vless", `"email":"b","id":"` + testUUID + `"`},
	} {
		inbound := &model.Inbound{
			Tag: string(in.protocol), Enable: true, Port: 2000 + i, Protocol: in.protocol, Remark: string(in.protocol),
			Settings:       `{"clients":[{` + in.client + `,"subId":"s","enable":true}],"decryption":"none"}`,
			StreamSettings: `{"network":"tcp","tcpSettings":{}}`,
		}
		if err := database.GetDB().Create(inbound).Error; err != nil {
			t.Fatal(err)
		}
		stats := &xray.ClientTraffic{InboundId: inbound.Id, Email: []string{"a", "b"}[i], Enable: true, Up: 1 << 20, Total: 1 << 30}
		if err := database.GetDB().Create(stats).Error; err != nil {
			t.Fatal(err)
		}
	}
}

func testEngine(options SubOptions) *gin.Engine {
	gin.SetMode(gin.TestMode)
	engine := gin.New()
	engine.SetFuncMap(template.FuncMap{"i18n": func(key string, _ ...string) string { return key }})
	if err := setEmbeddedTemplates(engine); err != nil {
		panic(err)
	}
	NewSUBController(engine.Group("/"), "/sub/", "/json/", "/clash/", true, true, false, false, "-ieo", "10",
		"", "", "", "", "", "", "", "", false, "", options)
	return engine
}

// get requests path; headers are name, value pairs.
func get(engine *gin.Engine, path string, headers ...string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodGet, path, nil)
	for i := 0; i+1 < len(headers); i += 2 {
		req.Header.Set(headers[i], headers[i+1])
	}
	w := httptest.NewRecorder()
	engine.ServeHTTP(w, req)
	return w
}

func TestHideSettingsHeader(t *testing.T) {
	testDB(t)
	for _, path := range []string{"/sub/s", "/json/s", "/clash/s"} {
		if got := get(testEngine(SubOptions{}), path); got.Code != 200 || got.Header().Get("Hide-Settings") != "" {
			t.Errorf("%s off: %d %q", path, got.Code, got.Header().Get("Hide-Settings"))
		}
		if got := get(testEngine(SubOptions{HideSettings: true}), path); got.Header().Get("Hide-Settings") != "1" {
			t.Errorf("%s on: header missing", path)
		}
	}
}
