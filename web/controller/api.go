package controller

import (
	"net/http"
	"strings"

	"github.com/mhsanaei/3x-ui/v2/web/service"
	"github.com/mhsanaei/3x-ui/v2/web/session"

	"github.com/gin-gonic/gin"
)

// APIController handles the main API routes for the 3x-ui panel, including inbounds and server management.
type APIController struct {
	BaseController
	settingService    service.SettingService
	userService       service.UserService
	inboundController *InboundController
	serverController  *ServerController
	Tgbot             service.Tgbot
}

// NewAPIController creates a new APIController instance and initializes its routes.
func NewAPIController(g *gin.RouterGroup, customGeo *service.CustomGeoService) *APIController {
	a := &APIController{}
	a.initRouter(g, customGeo)
	return a
}

// checkAPIAuth is a middleware that returns 404 for unauthenticated API requests
// to hide the existence of API endpoints from unauthorized users
func (a *APIController) checkAPIAuth(c *gin.Context) {
	if session.IsLogin(c) {
		c.Next()
		return
	}
	token, ok := strings.CutPrefix(c.GetHeader("Authorization"), "Bearer ")
	scope := ""
	if ok {
		scope = a.settingService.APITokenScope(token)
	}
	if scope == "" {
		c.AbortWithStatus(http.StatusNotFound)
		return
	}
	route, _ := strings.CutPrefix(c.FullPath(), c.GetString("base_path")+"panel/api/")
	if scope != service.APITokenFull && !readRoutes[c.Request.Method+" "+route] {
		c.AbortWithStatus(http.StatusForbidden)
		return
	}
	user, err := a.userService.GetFirstUser()
	if err != nil {
		c.AbortWithStatus(http.StatusInternalServerError)
		return
	}
	session.SetAPIUser(c, user)
	c.Next()
}

// readRoutes is all a read token reaches. It is a list of what is allowed, because some
// GET routes hand out the whole database or send it away.
var readRoutes = map[string]bool{
	"GET inbounds/list":                            true,
	"GET inbounds/options":                         true,
	"GET inbounds/get/:id":                         true,
	"GET inbounds/getClientTraffics/:email":        true,
	"GET inbounds/getClientTrafficsById/:id":       true,
	"GET inbounds/getClientTrafficsByTgId/:tgId":   true,
	"GET inbounds/getClientTrafficsBySubId/:subId": true,
	"GET inbounds/subLinks/:subId":                 true,
	"GET inbounds/links/:email":                    true,
	"GET inbounds/shareLinks":                      true,
	"POST inbounds/onlines":                        true,
	"POST inbounds/lastOnline":                     true,
	"POST inbounds/clientIps/:email":               true,
	"GET server/status":                            true,
	"GET server/cpuHistory/:bucket":                true,
	"GET server/history/:bucket":                   true,
	"GET server/historyMetrics":                    true,
	"GET server/getXrayVersion":                    true,
}

// initRouter sets up the API routes for inbounds, server, and other endpoints.
func (a *APIController) initRouter(g *gin.RouterGroup, customGeo *service.CustomGeoService) {
	a.mountMCP(g)
	// Main API group
	api := g.Group("/panel/api")
	api.Use(a.checkAPIAuth, auditWrite)
	mountCores(api)
	mountLocal(api)

	// Inbounds API
	inbounds := api.Group("/inbounds")
	a.inboundController = NewInboundController(inbounds)

	// Server API
	server := api.Group("/server")
	a.serverController = NewServerController(server)

	NewCustomGeoController(api.Group("/custom-geo"), customGeo)

	// Extra routes
	api.GET("/backuptotgbot", a.BackuptoTgbot)
}

// BackuptoTgbot sends a backup of the panel data to Telegram bot admins.
func (a *APIController) BackuptoTgbot(c *gin.Context) {
	a.Tgbot.SendBackupToAdmins()
}
