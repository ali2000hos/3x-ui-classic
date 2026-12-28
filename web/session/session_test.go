package session

import (
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"

	"github.com/mhsanaei/3x-ui/v2/database"
	"github.com/mhsanaei/3x-ui/v2/database/model"

	"github.com/gin-contrib/sessions"
	"github.com/gin-contrib/sessions/cookie"
	"github.com/gin-gonic/gin"
)

func TestClearSessionDropsTheCookieOfAnEarlierBasePath(t *testing.T) {
	for base, want := range map[string][]string{"/": {"/"}, "/panel-x/": {"/panel-x/", "/"}} {
		engine := gin.New()
		engine.Use(sessions.Sessions(CookieName, cookie.NewStore([]byte("secret"))))
		engine.GET("/out", func(c *gin.Context) {
			c.Set("base_path", base)
			if err := ClearSession(c); err != nil {
				t.Fatal(err)
			}
		})
		rec := httptest.NewRecorder()
		engine.ServeHTTP(rec, httptest.NewRequest("GET", "/out", nil))
		cookies := rec.Result().Cookies()
		if len(cookies) != len(want) {
			t.Fatalf("base %q: cookies %v", base, cookies)
		}
		for i, c := range cookies {
			if c.Name != CookieName || c.Path != want[i] || c.MaxAge >= 0 {
				t.Errorf("base %q: %v", base, c)
			}
		}
	}
}

func TestSessionsEndOnPasswordChangeAndRevocation(t *testing.T) {
	gin.SetMode(gin.TestMode)
	if err := database.InitDB(filepath.Join(t.TempDir(), "x.db")); err != nil {
		t.Fatal(err)
	}
	defer database.CloseDB()
	user := &model.User{}
	if err := database.GetDB().First(user).Error; err != nil {
		t.Fatal(err)
	}
	engine := gin.New()
	engine.Use(sessions.Sessions("s", cookie.NewStore([]byte("secret"))))
	engine.GET("/in", func(c *gin.Context) { _ = SetLoginUser(c, user) })
	engine.GET("/check", func(c *gin.Context) {
		if !IsLogin(c) {
			c.Status(http.StatusUnauthorized)
		}
	})
	login := func() *http.Cookie {
		w := httptest.NewRecorder()
		engine.ServeHTTP(w, httptest.NewRequest("GET", "/in", nil))
		return w.Result().Cookies()[0]
	}
	check := func(c *http.Cookie) int {
		r := httptest.NewRequest("GET", "/check", nil)
		r.AddCookie(c)
		w := httptest.NewRecorder()
		engine.ServeHTTP(w, r)
		return w.Code
	}

	first := login()
	if check(first) != http.StatusOK {
		t.Fatal("a fresh session is refused")
	}
	if err := RevokeAll(); err != nil {
		t.Fatal(err)
	}
	second := login()
	if check(first) != http.StatusUnauthorized || check(second) != http.StatusOK {
		t.Error("revocation did not split old and new sessions")
	}
	database.GetDB().Model(user).Update("password", "another hash")
	if check(second) != http.StatusUnauthorized {
		t.Error("a session outlived the password")
	}
}
