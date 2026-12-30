package controller

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mhsanaei/3x-ui/v2/database"
	"github.com/mhsanaei/3x-ui/v2/database/model"
	"github.com/mhsanaei/3x-ui/v2/logger"
	"github.com/mhsanaei/3x-ui/v2/web/middleware"
	"github.com/mhsanaei/3x-ui/v2/web/service"
	"github.com/mhsanaei/3x-ui/v2/web/session"

	"github.com/gin-contrib/sessions"
	"github.com/gin-contrib/sessions/cookie"
	"github.com/gin-gonic/gin"
)

func TestAPITokenScopes(t *testing.T) {
	logger.InitLogger(0)
	gin.SetMode(gin.TestMode)
	if err := database.InitDB(filepath.Join(t.TempDir(), "x.db")); err != nil {
		t.Fatal(err)
	}
	defer database.CloseDB()
	engine := gin.New()
	engine.Use(sessions.Sessions("s", cookie.NewStore([]byte("secret"))))
	engine.Use(func(c *gin.Context) { c.Set("base_path", "/x/") })
	a := &APIController{}
	api := engine.Group("/x/panel/api", a.checkAPIAuth)
	ok := func(c *gin.Context) {
		if session.GetLoginUser(c).Id == 0 {
			c.Status(http.StatusInternalServerError)
		}
	}
	api.GET("/inbounds/list", ok)
	api.GET("/server/getDb", ok)
	mountOverview(api.Group("/server"))
	mountCores(api)
	mountLocal(api)
	t.Setenv("XUI_DB_FOLDER", t.TempDir())
	if err := service.OpenCores(); err != nil {
		t.Fatal(err)
	}
	defer service.StopCores()
	command := func(token, body string) *httptest.ResponseRecorder {
		r := httptest.NewRequest("POST", "/x/panel/api/cores", strings.NewReader(body))
		r.Header.Set("Authorization", "Bearer "+token)
		r.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		engine.ServeHTTP(w, r)
		return w
	}
	call := func(path, token string) int {
		r := httptest.NewRequest("GET", "/x/panel/api/"+path, nil)
		if token != "" {
			r.Header.Set("Authorization", "Bearer "+token)
		}
		w := httptest.NewRecorder()
		engine.ServeHTTP(w, r)
		return w.Code
	}
	settings := &service.SettingService{}
	read, err := settings.NewAPIToken(service.APITokenRead, 1)
	if err != nil {
		t.Fatal(err)
	}
	if call("inbounds/list", "") != http.StatusNotFound || call("inbounds/list", "wrong") != http.StatusNotFound {
		t.Error("no token, no API")
	}
	if call("inbounds/list", read) != http.StatusOK || call("server/getDb", read) != http.StatusForbidden {
		t.Error("read scope")
	}
	const checkDNS = `{"Action":"dnsHealth","Instance":{"Name":"test","Options":{"probe":"ssh"}}}`
	if command(read, checkDNS).Code != http.StatusForbidden {
		t.Fatal("DNS tunnel tests require full access")
	}
	if call("cores", "") != 404 || call("cores", read) != 403 || command(read, "{}").Code != 403 {
		t.Fatal("core access must require full scope")
	}
	if call("local", "") != 404 || call("local", read) != 403 {
		t.Fatal("local settings require full access")
	}
	for _, path := range []string{"local", "local/download"} {
		r := httptest.NewRequest("POST", "/x/panel/api/"+path, strings.NewReader("{}"))
		r.Header.Set("Authorization", "Bearer "+read)
		r.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		engine.ServeHTTP(w, r)
		if w.Code != 403 {
			t.Fatalf("%s: %d", path, w.Code)
		}
	}
	dashboard := []string{"server/navigation", "server/overview"}
	for _, path := range dashboard {
		if call(path, "") != 404 || call(path, read) != 403 {
			t.Fatal("panel session required for", path)
		}
	}
	full, err := settings.NewAPIToken(service.APITokenFull, 0)
	if err != nil {
		t.Fatal(err)
	}
	for _, path := range dashboard {
		if call(path, full) != 403 {
			t.Fatal("panel session required for", path)
		}
	}
	if call("cores", full) != 200 {
		t.Fatal("missing catalog")
	}
	for _, a := range []string{"connection", "apply", "removeRules", "install", "uninstall", "switch", "rollback", "delete"} {
		w := command(full, `{"Action":"`+a+`"}`)
		if w.Code != 200 || !strings.Contains(w.Body.String(), "confirmation required") {
			t.Fatalf("unguarded %s: %s", a, w.Body.String())
		}
	}
	if call("server/getDb", full) != http.StatusOK {
		t.Error("full scope")
	}
}

func TestPanelNamedTokens(t *testing.T) {
	if err := database.InitDB(filepath.Join(t.TempDir(), "token.db")); err != nil {
		t.Fatal(err)
	}
	defer database.CloseDB()
	engine := gin.New()
	engine.Use(sessions.Sessions(session.CookieName, cookie.NewStore([]byte("test-session"))), middleware.CSRF("/", session.CookieName))
	engine.GET("/panel/settings", func(c *gin.Context) {
		var user model.User
		if err := database.GetDB().First(&user).Error; err != nil {
			t.Fatal(err)
		}
		if err := session.SetLoginUser(c, &user); err != nil {
			t.Fatal(err)
		}
		c.String(200, c.GetString(middleware.CSRFToken))
	})
	NewSettingController(engine.Group("/panel"))
	w := httptest.NewRecorder()
	engine.ServeHTTP(w, httptest.NewRequest("GET", "https://example.test/panel/settings", nil))
	cookies := w.Result().Cookies()
	csrf := w.Body.String()
	send := func(action, origin, header, bearer string, code int) string {
		t.Helper()
		q := httptest.NewRequest("POST", "https://example.test/panel/setting/tokens", strings.NewReader("name=demo&action="+action))
		q.AddCookie(cookies[len(cookies)-1])
		q.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		q.Header.Set("Origin", origin)
		q.Header.Set("X-CSRF-Token", header)
		q.Header.Set("Authorization", bearer)
		rec := httptest.NewRecorder()
		engine.ServeHTTP(rec, q)
		if rec.Code != code {
			t.Fatalf("status %d for %s", rec.Code, action)
		}
		if code == 200 && (rec.Header().Get("Cache-Control") != "no-store" || !strings.Contains(rec.Body.String(), `"success":true`)) {
			t.Fatal(action)
		}
		return rec.Body.String()
	}
	const origin = "https://example.test"
	send("list", origin, "", "", 403)
	send("list", "https://another.test", csrf, "", 403)
	send("list", origin, csrf, "Bearer denied", 403)
	do := func(action string) string { return send(action, origin, csrf, "", 200) }
	var result struct{ Obj string }
	var s service.SettingService
	if json.Unmarshal([]byte(do("create&scope=read&days=30")), &result) != nil || s.APITokenScope(result.Obj) != "read" {
		t.Fatal("creation")
	}
	key := result.Obj
	if list := do("list"); strings.Contains(list, key) || strings.Contains(list, "hash") || !strings.Contains(list, "demo") {
		t.Fatal("metadata")
	}
	do("scope&scope=full")
	if s.APITokenScope(key) != "full" {
		t.Fatal("scope")
	}
	do("disable")
	if s.APITokenScope(key) != "" {
		t.Fatal("disable")
	}
	do("enable")
	if json.Unmarshal([]byte(do("rotate")), &result) != nil || s.APITokenScope(key) != "" || s.APITokenScope(result.Obj) != "full" {
		t.Fatal("rotation")
	}
	do("revoke")
	if s.APITokenScope(result.Obj) != "" {
		t.Fatal("revoke")
	}
}
