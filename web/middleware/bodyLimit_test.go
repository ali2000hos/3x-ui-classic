package middleware

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
)

func TestBodyLimit(t *testing.T) {
	gin.SetMode(gin.TestMode)
	engine := gin.New()
	engine.Use(BodyLimit(10))
	read := func(c *gin.Context) {
		if _, err := io.ReadAll(c.Request.Body); err != nil {
			c.Status(http.StatusRequestEntityTooLarge)
		}
	}
	engine.POST("/add", read)
	engine.POST("/server/importDB", read)
	for path, want := range map[string]int{"/add": http.StatusRequestEntityTooLarge, "/server/importDB": http.StatusOK} {
		response := httptest.NewRecorder()
		engine.ServeHTTP(response, httptest.NewRequest("POST", path, strings.NewReader(strings.Repeat("x", 100))))
		if response.Code != want {
			t.Error(path, response.Code)
		}
	}
}
