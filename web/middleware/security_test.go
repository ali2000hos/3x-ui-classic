package middleware

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
)

func TestSecurityRefusesOtherSites(t *testing.T) {
	gin.SetMode(gin.TestMode)
	engine := gin.New()
	engine.Use(Security(0, true))
	engine.Any("/", func(c *gin.Context) {})
	for _, test := range []struct {
		method, site string
		want         int
	}{
		{"POST", "", http.StatusOK}, // scripts and plain HTTP
		{"POST", "same-origin", http.StatusOK},
		{"POST", "none", http.StatusOK},
		{"POST", "same-site", http.StatusForbidden},
		{"POST", "cross-site", http.StatusForbidden},
		{"GET", "cross-site", http.StatusOK}, // a link to the panel still opens it
	} {
		request := httptest.NewRequest(test.method, "/", nil)
		request.Header.Set("Sec-Fetch-Site", test.site)
		response := httptest.NewRecorder()
		engine.ServeHTTP(response, request)
		if response.Code != test.want || response.Header().Get("X-Content-Type-Options") != "nosniff" ||
			!strings.Contains(response.Header().Get("Content-Security-Policy"), "object-src 'none'") {
			t.Error(test.method, test.site, response.Code)
		}
	}
}

func TestSecurityIsOffByDefault(t *testing.T) {
	gin.SetMode(gin.TestMode)
	engine := gin.New()
	engine.Use(Security(0, false))
	engine.Any("/", func(c *gin.Context) {})
	for _, site := range []string{"same-site", "cross-site"} {
		request := httptest.NewRequest("POST", "/", nil)
		request.Header.Set("Sec-Fetch-Site", site)
		response := httptest.NewRecorder()
		engine.ServeHTTP(response, request)
		if response.Code != http.StatusOK || len(response.Header()) != 0 {
			t.Error(site, response.Code, response.Header())
		}
	}
}

func TestHSTSOnlyOverTLS(t *testing.T) {
	gin.SetMode(gin.TestMode)
	for name, test := range map[string]struct {
		days int
		url  string
		want string
	}{
		"off":   {0, "https://h/", ""},
		"plain": {2, "http://h/", ""},
		"tls":   {2, "https://h/", "max-age=172800"},
	} {
		engine := gin.New()
		engine.Use(Security(test.days, false))
		response := httptest.NewRecorder()
		engine.ServeHTTP(response, httptest.NewRequest("GET", test.url, nil))
		if got := response.Header().Get("Strict-Transport-Security"); got != test.want {
			t.Error(name, got)
		}
	}
}
