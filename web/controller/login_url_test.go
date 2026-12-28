package controller

import (
	"net/http/httptest"
	"testing"

	"github.com/gin-gonic/gin"
)

func TestLoginURL(t *testing.T) {
	for path, want := range map[string]string{
		"/x/panel/inbounds": "/x/?next=panel%2Finbounds",
		"/x/panel/":         "/x/",
		"/x/other":          "/x/",
	} {
		c, _ := gin.CreateTestContext(httptest.NewRecorder())
		c.Request = httptest.NewRequest("GET", path, nil)
		c.Set("base_path", "/x/")
		if got := loginURL(c); got != want {
			t.Error(path, got)
		}
	}
}
