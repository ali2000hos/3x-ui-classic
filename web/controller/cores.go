package controller

import (
	"errors"
	"net/http"

	"github.com/gin-gonic/gin"
	"github.com/mhsanaei/3x-ui/v2/web/service"
)

func mountCores(api *gin.RouterGroup) {
	api.GET("/cores", func(c *gin.Context) {
		c.Header("Cache-Control", "no-store")
		m, e := service.Cores()
		if e != nil {
			jsonObj(c, nil, e)
			return
		}
		jsonObj(c, m.Snapshot(), nil)
	})
	api.POST("/cores", func(c *gin.Context) {
		c.Header("Cache-Control", "no-store")
		c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, 64<<10)
		var cmd service.CoreCommand
		if c.ContentType() != "application/json" || c.ShouldBindJSON(&cmd) != nil {
			jsonObj(c, nil, errors.New("expected a JSON core command"))
			return
		}
		result, e := cmd.Run(c.Request.Context())
		jsonObj(c, result, e)
	})
}
