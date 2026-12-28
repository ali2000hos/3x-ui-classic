package controller

import (
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mhsanaei/3x-ui/v2/database"
	"github.com/mhsanaei/3x-ui/v2/logger"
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
	full, err := settings.NewAPIToken(service.APITokenFull, 0)
	if err != nil {
		t.Fatal(err)
	}
	if call("cores", full) != 200 {
		t.Fatal("missing catalog")
	}
	for _, a := range []string{"apply", "removeRules", "install", "uninstall", "switch", "rollback", "delete"} {
		w := command(full, `{"Action":"`+a+`"}`)
		if w.Code != 200 || !strings.Contains(w.Body.String(), "confirmation required") {
			t.Fatalf("unguarded %s: %s", a, w.Body.String())
		}
	}
	if call("server/getDb", full) != http.StatusOK {
		t.Error("full scope")
	}
}
