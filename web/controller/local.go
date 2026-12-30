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
	"github.com/mhsanaei/3x-ui/v2/web/session"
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
		switch cmd.Action {
		case "domains", "dns-watch", "dns-stop", "dns-accept":
			c.Set("auditRead", cmd.Action == "domains")
			c.Set("auditAction", cmd.Action)
			select {
			case healthSlots <- struct{}{}:
				defer func() { <-healthSlots }()
			default:
				c.Status(http.StatusTooManyRequests)
				return
			}
			owner := session.GetLoginUser(c).Id
			if cmd.Action == "domains" {
				v, e := service.LocalDomains(c.Request.Context(), owner, cmd.Domain)
				jsonObj(c, v, e)
			} else {
				v, e := service.LocalDNSAction(owner, cmd)
				jsonObj(c, v, e)
			}
			return
		case "tls-preview", "tls-rollback-preview", "tls-apply", "tls-rollback":
			c.Set("auditRead", cmd.Action == "tls-preview" || cmd.Action == "tls-rollback-preview")
			c.Set("auditAction", cmd.Action)
			v, e := service.LocalTLSAction(cmd, session.GetLoginUser(c).Id)
			jsonObj(c, v, e)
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
