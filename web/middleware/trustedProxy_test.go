package middleware

import (
	"net/http/httptest"
	"testing"

	"github.com/gin-gonic/gin"
)

func TestTrustedProxies(t *testing.T) {
	gin.SetMode(gin.TestMode)
	for name, test := range map[string]struct{ list, remote, ip, host, realIP string }{
		"empty list keeps the headers": {"", "203.0.113.7:1", "203.0.113.7", "h.example", "8.8.8.8"},
		"stranger's headers dropped":   {"10.0.0.0/8", "203.0.113.7:1", "203.0.113.7", "", ""},
		"listed proxy":                 {"10.0.0.0/8", "10.0.0.2:1", "8.8.8.8", "h.example", "8.8.8.8"},
	} {
		engine := gin.New()
		engine.Use(TrustedProxies(test.list))
		engine.GET("/", func(c *gin.Context) {
			if got := [3]string{c.GetString(ClientIPKey), c.GetHeader("X-Forwarded-Host"), c.GetHeader("X-Real-IP")}; got != [3]string{test.ip, test.host, test.realIP} {
				t.Error(name, got)
			}
		})
		request := httptest.NewRequest("GET", "/", nil)
		request.RemoteAddr = test.remote
		request.Header.Set("X-Real-IP", "8.8.8.8")
		request.Header.Set("X-Forwarded-Host", "h.example")
		engine.ServeHTTP(httptest.NewRecorder(), request)
	}
}

func TestUnlimited(t *testing.T) {
	gin.SetMode(gin.TestMode)
	for name, test := range map[string]struct {
		list, remote, xff, realIP string
		want                      bool
	}{
		"tunnel":                       {"", "127.0.0.1:1", "", "", true},
		"unlisted local proxy":         {"", "127.0.0.1:1", "203.0.113.7", "", true},
		"tunnel beside a listed proxy": {"127.0.0.1", "127.0.0.1:1", "", "", true},
		"listed local proxy":           {"127.0.0.1", "127.0.0.1:1", "203.0.113.7", "", false},
		"visitor claiming loopback":    {"127.0.0.1", "127.0.0.1:1", "127.0.0.1", "203.0.113.7", false},
		"stranger claiming loopback":   {"", "203.0.113.7:1", "127.0.0.1", "127.0.0.1", false},
	} {
		engine := gin.New()
		engine.Use(TrustedProxies(test.list))
		engine.GET("/", func(c *gin.Context) {
			if c.GetBool(UnlimitedKey) != test.want {
				t.Error(name)
			}
		})
		request := httptest.NewRequest("GET", "/", nil)
		request.RemoteAddr = test.remote
		if test.xff != "" {
			request.Header.Set("X-Forwarded-For", test.xff)
		}
		if test.realIP != "" {
			request.Header.Set("X-Real-IP", test.realIP)
		}
		engine.ServeHTTP(httptest.NewRecorder(), request)
	}
}
