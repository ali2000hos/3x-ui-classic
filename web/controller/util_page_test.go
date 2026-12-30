package controller

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gin-contrib/gzip"
	"github.com/gin-gonic/gin"
)

func TestReusablePage(t *testing.T) {
	gin.SetMode(gin.TestMode)
	text, token := "page one", ""
	engine := gin.New()
	engine.Use(gzip.Gzip(gzip.DefaultCompression))
	engine.GET("/", func(c *gin.Context) {
		if token != "" {
			c.Header("Cache-Control", "no-store")
			c.Set("csrf_token", token)
		}
		reusable(c, func() { c.String(http.StatusOK, text) })
	})
	get := func(tag string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodGet, "/", nil)
		r.Header.Set("If-None-Match", tag)
		r.Header.Set("Accept-Encoding", "gzip")
		w := httptest.NewRecorder()
		engine.ServeHTTP(w, r)
		return w
	}
	first := get("")
	tag := first.Header().Get("ETag")
	if first.Code != http.StatusOK || tag == "" || first.Body.Len() == 0 {
		t.Fatalf("first load: %d %q %d bytes", first.Code, tag, first.Body.Len())
	}
	if again := get(tag); again.Code != http.StatusNotModified || again.Body.Len() != 0 {
		t.Fatalf("same page: %d with %d bytes", again.Code, again.Body.Len())
	}
	text = "page two"
	if changed := get(tag); changed.Code != http.StatusOK || changed.Header().Get("ETag") == tag {
		t.Fatalf("changed page: %d", changed.Code)
	}
	token = "secret"
	if kept := get(tag); kept.Header().Get("ETag") != "" || kept.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("page with a token must stay no-store: %v", kept.Header())
	}
}
