package controller

import (
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/mhsanaei/3x-ui/v2/database"
	"github.com/mhsanaei/3x-ui/v2/database/model"
	"github.com/mhsanaei/3x-ui/v2/web/session"
)

func TestAuditScopeAndRedaction(t *testing.T) {
	if err := database.InitDB(filepath.Join(t.TempDir(), "events.db")); err != nil {
		t.Fatal(err)
	}
	defer database.CloseDB()
	db := database.GetDB()
	if e := db.Create(&model.AdminEvent{Actor: 7, Change: "expired", At: 1}).Error; e != nil {
		t.Fatal(e)
	}
	g := gin.New()
	actor := 7
	g.Use(func(c *gin.Context) { session.SetAPIUser(c, &model.User{Id: actor}) })
	g.POST("/panel/api/inbounds/updateClient/:clientId", auditWrite, func(c *gin.Context) {
		auditInbound(c, &model.Inbound{Id: 1}, &model.Inbound{Enable: true, Settings: `{"clients":[{"email":"sensitive","password":"sensitive","enable":true}]}`})
		c.Set("auditError", true)
		c.JSON(200, false)
	})
	g.GET("/audit", auditRows)
	w := httptest.NewRecorder()
	g.ServeHTTP(w, httptest.NewRequest("POST", "/panel/api/inbounds/updateClient/sensitive?pass=sensitive", strings.NewReader("sensitive")))
	for _, id := range []int{7, 8} {
		actor = id
		w = httptest.NewRecorder()
		g.ServeHTTP(w, httptest.NewRequest("GET", "/audit", nil))
		s := w.Body.String()
		if strings.Contains(s, "sensitive") || strings.Contains(s, "expired") || strings.Contains(s, "failed") != (id == 7) {
			t.Fatal("unsafe or missing audit entry")
		}
		if id == 7 && !strings.Contains(s, "enabled clients 0") {
			t.Fatal("missing redacted client diff")
		}
	}
	var count int64
	if db.Model(&model.AdminEvent{}).Count(&count).Error != nil || count != 1 {
		t.Fatal("retention")
	}
}

func TestAuditStructure(t *testing.T) {
	old := `{"config":{"outbounds":[{"tag":"private","password":"one"}],"dns":{"servers":["private"]}}}`
	next := `{"config":{"outbounds":[{"password":"two","tag":"private"}],"dns":{"servers":["private","hidden"]},"route":{"rules":[{"token":"never"}]},"untrusted":"hidden"}}`
	got := auditGraph(old, next, "config.")
	if got != ", config.outbounds 1 -> 1 (1 modified), config.dns.servers 1 -> 2, config.route.rules 0 -> 1" {
		t.Fatal("unexpected audit fields")
	}
	if auditChanges(`[{"template":{"secret":1}}]`, `[{"template":{"secret":2}}]`, "template") != ", template 1 -> 1 (1 modified)" {
		t.Fatal("profile diff")
	}
	if auditChanges("token", "secret", "template") != ", unstructured change" {
		t.Fatal("parse error leak")
	}
	if auditGraph(`{"outbounds":[{"a":1,"b":2}]}`, `{"outbounds":[{"b":2,"a":1}]}`, "") != "" {
		t.Fatal("formatting only")
	}
}

func TestAuditRoutesAndProxyAuth(t *testing.T) {
	if err := database.InitDB(filepath.Join(t.TempDir(), "routes.db")); err != nil {
		t.Fatal(err)
	}
	defer database.CloseDB()
	for _, base := range []string{"/", "/x/panel/y/", "/panel/"} {
		g := gin.New()
		g.Use(func(c *gin.Context) {
			c.Set("base_path", base)
			session.SetAPIUser(c, &model.User{Id: 1})
		})
		for _, route := range []string{"panel/api/inbounds/onlines", "panel/api/server/logs/:count", "panel/xray/", "panel/setting/update"} {
			g.POST(base+route, auditWrite, func(c *gin.Context) { c.JSON(200, true) })
		}
		for _, path := range []string{"panel/api/inbounds/onlines", "panel/api/server/logs/9", "panel/xray/", "panel/setting/update"} {
			r := httptest.NewRequest("POST", base+path, nil)
			r.Header.Set("Authorization", "Basic cHJveHk6cHJveHk=")
			g.ServeHTTP(httptest.NewRecorder(), r)
		}
		var rows []model.AdminEvent
		database.GetDB().Find(&rows)
		if len(rows) != 1 || rows[0].Section != "setting" || rows[0].Action != "update" || rows[0].Change != "panel" {
			t.Fatalf("base %q: %+v", base, rows)
		}
		database.GetDB().Where("1=1").Delete(&model.AdminEvent{})
	}
}
