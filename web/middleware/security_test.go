package middleware

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gin-gonic/gin"
)

func TestSecurityRefusesOtherSites(t *testing.T) {
	gin.SetMode(gin.TestMode)
	engine := gin.New()
	engine.Use(Security())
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
		if response.Code != test.want || response.Header().Get("X-Content-Type-Options") != "nosniff" {
			t.Error(test.method, test.site, response.Code)
		}
	}
}
