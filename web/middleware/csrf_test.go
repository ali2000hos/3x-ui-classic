package middleware

import (
	"github.com/gin-contrib/sessions"
	"github.com/gin-contrib/sessions/cookie"
	"github.com/gin-gonic/gin"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestSessionCSRF(t *testing.T) {
	r := gin.New()
	r.Use(sessions.Sessions("sess", cookie.NewStore([]byte("csrf-test-session-key"))), CSRF("/a/", "sess"))
	h := func(c *gin.Context) { c.String(200, c.GetString(CSRFToken)) }
	r.GET("/a/", h)
	r.POST("/a/login", h)
	r.POST("/a/panel/api/mcp", h)
	w := httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest("GET", "/a/", nil))
	token := w.Body.String()
	if len(token) < 32 || len(w.Result().Cookies()) != 1 {
		t.Fatalf("missing csrf token: status %d", w.Code)
	}
	cookie := w.Result().Cookies()[0]
	for _, tt := range []struct {
		path, header    string
		session, bearer bool
		want            int
	}{
		{"login", token, true, false, 200}, {"login", "", true, false, 403}, {"login", "wrong", true, false, 403}, {"login", token, false, false, 403},
		{"panel/api/mcp", "", false, true, 200}, {"panel/api/mcp", "", true, true, 403}, {"panel/api/mcp", token, true, false, 200},
	} {
		q := httptest.NewRequest(http.MethodPost, "/a/"+tt.path, nil)
		if tt.session {
			q.AddCookie(cookie)
		}
		if tt.bearer {
			q.Header.Set("Authorization", "Bearer test")
		}
		q.Header.Set("X-CSRF-Token", tt.header)
		w = httptest.NewRecorder()
		r.ServeHTTP(w, q)
		if (w.Body.String() == token) != (tt.session && tt.want == 200) {
			t.Error("verified browser token marker mismatch")
		}
		if w.Code != tt.want {
			t.Errorf("%+v got %d", tt, w.Code)
		}
	}
}
