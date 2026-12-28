package session

import (
	"net/http/httptest"
	"testing"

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
