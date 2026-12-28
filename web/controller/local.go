package controller

import (
	"errors"
	"io"
	"net/http"

	"github.com/gin-gonic/gin"
	"github.com/mhsanaei/3x-ui/v2/config"
	"github.com/mhsanaei/3x-ui/v2/database"
	"github.com/mhsanaei/3x-ui/v2/localops"
	"github.com/mhsanaei/3x-ui/v2/web/service"
)

func mountLocal(api *gin.RouterGroup) {
	api.GET("/local", func(c *gin.Context) {
		c.Header("Cache-Control", "no-store")
		targets, e := service.LocalTargets()
		if e != nil {
			jsonObj(c, nil, e)
			return
		}
		v, e := service.LocalHost().View(targets)
		jsonObj(c, v, e)
	})
	api.POST("/local", func(c *gin.Context) {
		c.Header("Cache-Control", "no-store")
		c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, 256<<10)
		var cmd localops.Command
		if c.ContentType() != "application/json" || c.ShouldBindJSON(&cmd) != nil {
			jsonObj(c, nil, errors.New("expected JSON request"))
			return
		}
		if cmd.Action == "schedule" || cmd.Action == "backup" {
			v, e := service.LocalHost().BackupAction(cmd, database.Snapshot)
			jsonObj(c, v, e)
			return
		}
		targets, e := service.LocalTargets()
		if e != nil {
			jsonObj(c, nil, e)
			return
		}
		v, e := service.LocalHost().Sites(c.Request.Context(), cmd, targets, service.LocalClient())
		jsonObj(c, v, e)
	})
	api.POST("/local/download", func(c *gin.Context) {
		c.Header("Cache-Control", "no-store")
		var req struct {
			Name       string
			AcceptRisk bool
		}
		c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, 1024)
		if c.ContentType() != "application/json" || c.ShouldBindJSON(&req) != nil {
			c.AbortWithStatus(400)
			return
		}
		f, e := localops.OpenBackup(config.GetDBFolderPath(), req.Name, req.AcceptRisk)
		if e != nil {
			c.AbortWithStatus(403)
			return
		}
		defer f.Close()
		c.Header("Content-Disposition", "attachment; filename="+req.Name)
		c.Header("Content-Type", "application/octet-stream")
		io.Copy(c.Writer, f)
	})
}
