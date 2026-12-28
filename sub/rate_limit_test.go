package sub

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/mhsanaei/3x-ui/v2/util/ratelimit"

	"github.com/gin-gonic/gin"
)

func TestSubscriptionRateLimit(t *testing.T) {
	gin.SetMode(gin.TestMode)
	engine := gin.New()
	a := &SUBController{subPath: "/sub/", options: SubOptions{RateLimit: ratelimit.New(1, time.Minute)}}
	a.initRouter(engine.Group("/"))
	engine.GET("/other", func(c *gin.Context) {})
	get := func() int {
		a.options.RateLimit.Allow("")
		w := httptest.NewRecorder()
		engine.ServeHTTP(w, httptest.NewRequest("GET", "/sub/x", nil))
		return w.Code
	}
	if code := get(); code != http.StatusTooManyRequests {
		t.Fatal(code)
	}
	w := httptest.NewRecorder()
	engine.ServeHTTP(w, httptest.NewRequest("GET", "/other", nil))
	if w.Code != http.StatusOK {
		t.Fatal("the limit reaches beyond the subscription routes", w.Code)
	}
}
