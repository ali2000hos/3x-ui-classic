package controller

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/gin-gonic/gin"
	"github.com/mhsanaei/3x-ui/v2/web/middleware"
	"github.com/mhsanaei/3x-ui/v2/web/service"
	"github.com/mhsanaei/3x-ui/v2/web/session"
)

var ExportSingLinks func(string) (string, error)
var ImportSingOutbounds func(string) (string, error)

// Sensitive browser commands require the signed panel session and CSRF middleware.
func securePanelCookie(c *gin.Context) string {
	origin, err := url.Parse(c.GetHeader("Origin"))
	cookie, e := c.Cookie(session.CookieName)
	if err != nil || origin.Host != c.Request.Host || origin.User != nil || origin.Scheme != "https" && !(origin.Scheme == "http" && (origin.Hostname() == "localhost" || origin.Hostname() == "127.0.0.1" || origin.Hostname() == "::1")) ||
		e != nil || cookie == "" || session.GetLoginUser(c) == nil || c.GetString(middleware.CSRFToken) == "" {
		return ""
	}
	return cookie
}

func mountCores(api *gin.RouterGroup) {
	api.GET("/cores/audit", auditRows)
	api.GET("/cores/quality", func(c *gin.Context) {
		c.Header("Cache-Control", "no-store")
		jsonObj(c, service.ConnectionQuality(c.Request.Context(), session.GetLoginUser(c).Id), nil)
	})
	api.GET("/cores/flows", func(c *gin.Context) {
		c.Header("Cache-Control", "no-store")
		jsonObj(c, service.SingFlows(session.GetLoginUser(c).Id), nil)
	})
	api.GET("/cores", func(c *gin.Context) {
		c.Header("Cache-Control", "no-store")
		status, e := service.CoreStatus()
		if e == nil {
			status.Certificates, e = (&service.SettingService{}).SharedCertificates(session.GetLoginUser(c).Id)
		}
		if e != nil {
			jsonObj(c, nil, e)
			return
		}
		jsonObj(c, status, nil)
	})
	api.POST("/cores", func(c *gin.Context) {
		c.Header("Cache-Control", "no-store")
		c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, 2<<20)
		var cmd service.CoreCommand
		if c.ContentType() != "application/json" || c.ShouldBindJSON(&cmd) != nil {
			jsonObj(c, nil, errors.New("expected a JSON core command"))
			return
		}
		if cmd.Action == "firefoxLogin" || cmd.Action == "windscribeLogin" || cmd.Action == "surfsharkLogin" || cmd.Action == "protonLogin" || cmd.Action == "nordLogin" || cmd.Login != nil {
			save := cmd.Action == "providerCreate" || cmd.Action == "providerRefresh" || cmd.Action == "planSync" || cmd.Action == "planSchedule" || cmd.Action == "planLogout"
			cookie := securePanelCookie(c)
			if cookie == "" || cmd.Login == nil || !cmd.Confirm {
				c.AbortWithStatus(http.StatusForbidden)
				return
			}
			if save {
				c.Set("auditAction", cmd.Action)
			} else {
				c.Set("auditRead", true)
			}
			result, err := cmd.ProviderSignIn(c.Request.Context(), sha256.Sum256([]byte(cookie)))
			jsonObj(c, result, err)
			return
		}
		switch cmd.Action {
		case "create", "hostProfile", "revokeVPN", "wsnetInstall", "wsnetRollback", "providerCreate", "install", "uninstall", "switch", "rollback", "edit", "delete", "start", "stop", "restart", "apply", "removeRules", "connection", "telegram", "maintenanceOn", "maintenanceOff", "disconnect", "closeFlow", "singImport":
			c.Set("auditAction", cmd.Action)
		case "preview", "providerRelays", "gostPreview", "singPreview", "test", "hostStatus", "dnsHealth":
			c.Set("auditRead", true)
		}
		if cmd.Action == "maintenanceOn" || cmd.Action == "maintenanceOff" {
			switch cmd.Instance.Kind {
			case "sing-box", "xray", "tuic", "all", "telemt":
				if m, e := service.Cores(); e == nil {
					kind := cmd.Instance.Kind
					before := m.Maintenance(kind)
					defer func() { c.Set("auditDiff", fmt.Sprintf("%s maintenance %t -> %t", kind, before, m.Maintenance(kind))) }()
				}
			}
		}
		if cmd.Action == "singImport" {
			if ImportSingOutbounds == nil || !cmd.Confirm && strings.HasPrefix(strings.TrimSpace(cmd.Source), "https://") {
				jsonObj(c, nil, errors.New("confirm external subscription preview"))
				return
			}
			if cmd.Format != "" && (cmd.Format != "links" || ExportSingLinks == nil) {
				jsonObj(c, nil, errors.New("unsupported preview format"))
				return
			}
			result, e := ImportSingOutbounds(cmd.Source)
			if e == nil && cmd.Format == "links" {
				result, e = ExportSingLinks(result)
			}
			jsonObj(c, result, e)
			return
		}
		if cmd.Action == "singPreview" || cmd.Action == "disconnect" || cmd.Action == "closeFlow" || strings.HasPrefix(cmd.Instance.Name, "inbound-sb-") {
			result, e := service.SingCommand(session.GetLoginUser(c).Id, cmd)
			jsonObj(c, result, e)
			return
		}
		prefix := "inbound-tt-"
		if strings.HasPrefix(cmd.Instance.Name, "inbound-mi-") {
			prefix = "inbound-mi-"
		}
		if id, err := strconv.Atoi(strings.TrimPrefix(cmd.Instance.Name, prefix)); err == nil && cmd.Instance.Name == prefix+strconv.Itoa(id) {

			user := session.GetLoginUser(c)
			if user == nil {
				c.Status(403)
				return
			}
			err := service.TrustAction(user.Id, id, cmd)
			jsonObj(c, nil, err)
			return
		}
		result, e := cmd.Run(c.Request.Context())
		if errors.Is(e, service.ErrPanelTarget) {
			e = errors.New(I18nWeb(c, "pages.xray.dnsTargetPanel"))
		}
		jsonObj(c, result, e)
	})
}
