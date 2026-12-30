package controller

import (
	"github.com/mhsanaei/3x-ui/v2/web/middleware"

	"github.com/gin-gonic/gin"
)

// XUIController is the main controller for the X-UI panel, managing sub-controllers.
type XUIController struct {
	BaseController

	settingController     *SettingController
	xraySettingController *XraySettingController

	// Routes returns the routes of the server, for the API list page.
	Routes func() gin.RoutesInfo
}

// NewXUIController creates a new XUIController and initializes its routes.
func NewXUIController(g *gin.RouterGroup) *XUIController {
	a := &XUIController{}
	a.initRouter(g)
	return a
}

// initRouter sets up the main panel routes and initializes sub-controllers.
func (a *XUIController) initRouter(g *gin.RouterGroup) {
	g = g.Group("/panel")
	g.Use(a.checkLogin, auditWrite)

	g.GET("/", a.index)
	g.GET("/inbounds", a.inbounds)
	g.GET("/settings", a.settings)
	g.GET("/xray", a.xraySettings)
	g.GET("/api-docs", a.apiDocsPage)

	a.settingController = NewSettingController(g)
	a.xraySettingController = NewXraySettingController(g)
}

// index renders the main panel index page.
func (a *XUIController) index(c *gin.Context) {
	html(c, "index.html", "pages.index.title", nil)
}

// inbounds renders the inbounds management page.
func (a *XUIController) inbounds(c *gin.Context) {
	html(c, "inbounds.html", "pages.inbounds.title", nil)
}

// settings renders the settings management page.
func (a *XUIController) settings(c *gin.Context) {
	limit, _ := a.settingController.settingService.GetLoginMaxFailures()
	html(c, "settings.html", "pages.settings.title", gin.H{"limit_skipped": middleware.LimitSkipped(c, limit > 0)})
}

// xraySettings renders the Xray settings page.
func (a *XUIController) xraySettings(c *gin.Context) {
	html(c, "xray.html", "pages.xray.title", nil)
}

// apiDocsPage renders the list of the panel's routes.
func (a *XUIController) apiDocsPage(c *gin.Context) {
	var routes []apiDocRoute
	if a.Routes != nil {
		routes = apiDocRoutes(a.Routes(), c.GetString("base_path"))
	}
	html(c, "api_docs.html", "menu.apiDocs", gin.H{"routes": routes})
}
