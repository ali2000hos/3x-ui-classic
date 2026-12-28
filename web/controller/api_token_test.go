package controller

import (
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"

	"github.com/mhsanaei/3x-ui/v2/database"
	"github.com/mhsanaei/3x-ui/v2/web/service"
	"github.com/mhsanaei/3x-ui/v2/web/session"

	"github.com/gin-contrib/sessions"
	"github.com/gin-contrib/sessions/cookie"
	"github.com/gin-gonic/gin"
)

func TestAPITokenScopes(t *testing.T) {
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
	full, err := settings.NewAPIToken(service.APITokenFull, 0)
	if err != nil {
		t.Fatal(err)
	}
	if call("server/getDb", full) != http.StatusOK {
		t.Error("full scope")
	}
}
