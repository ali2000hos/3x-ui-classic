package controller

import (
	"encoding/json"
	"strconv"

	"github.com/mhsanaei/3x-ui/v2/database/model"
	"github.com/mhsanaei/3x-ui/v2/web/service"

	"github.com/gin-gonic/gin"
)

// ClientExtrasController serves what is kept per client beside the inbound settings.
type ClientExtrasController struct {
	service service.ClientExtrasService
}

// initClientExtrasRoutes adds the routes to the inbound API group.
func initClientExtrasRoutes(g *gin.RouterGroup) {
	a := &ClientExtrasController{}
	g.GET("/externalLinks/:email", a.getExternalLinks)
	g.POST("/externalLinks/:email", a.setExternalLinks)
	g.POST("/addExternalLink", a.addExternalLink)
	g.GET("/devices/:email", a.getDevices)
	g.POST("/devices/:email", a.setDeviceLimit)
	g.POST("/manageDevice/:email", a.manageDevice)
	g.GET("/clientHistory/:email", a.getHistory)
	g.POST("/clientHistoryEnable", a.setHistoryEnabled)
}

func (a *ClientExtrasController) done(c *gin.Context, err error) {
	if err != nil {
		jsonMsg(c, I18nWeb(c, "somethingWentWrong"), err)
		return
	}
	jsonMsg(c, I18nWeb(c, "success"), nil)
}

func (a *ClientExtrasController) getExternalLinks(c *gin.Context) {
	links, err := a.service.ExternalLinks(c.Param("email"))
	if err != nil {
		jsonMsg(c, I18nWeb(c, "somethingWentWrong"), err)
		return
	}
	jsonObj(c, links, nil)
}

func (a *ClientExtrasController) setExternalLinks(c *gin.Context) {
	var links []model.ClientExternalLink
	err := json.Unmarshal([]byte(c.PostForm("links")), &links)
	if err == nil {
		err = a.service.SetExternalLinks(c.Param("email"), links)
	}
	a.done(c, err)
}

func (a *ClientExtrasController) addExternalLink(c *gin.Context) {
	var link model.ClientExternalLink
	err := json.Unmarshal([]byte(c.PostForm("link")), &link)
	if err != nil {
		jsonMsg(c, I18nWeb(c, "somethingWentWrong"), err)
		return
	}
	added, err := a.service.AddExternalLink(c.PostFormArray("emails"), link)
	if err != nil {
		jsonMsg(c, I18nWeb(c, "somethingWentWrong"), err)
		return
	}
	jsonObj(c, added, nil)
}

func (a *ClientExtrasController) getDevices(c *gin.Context) {
	devices, err := a.service.Devices(c.Param("email"))
	if err != nil {
		jsonMsg(c, I18nWeb(c, "somethingWentWrong"), err)
		return
	}
	jsonObj(c, devices, nil)
}

func (a *ClientExtrasController) setDeviceLimit(c *gin.Context) {
	limit, err := strconv.Atoi(c.PostForm("limit"))
	if err == nil {
		err = a.service.SetDeviceLimit(c.Param("email"), limit)
	}
	a.done(c, err)
}

func (a *ClientExtrasController) manageDevice(c *gin.Context) {
	id, _ := strconv.Atoi(c.PostForm("id")) // "clear" names none
	a.done(c, a.service.ManageDevice(c.Param("email"), id, c.PostForm("action")))
}

func (a *ClientExtrasController) getHistory(c *gin.Context) {
	history, err := a.service.History(c.Param("email"))
	if err != nil {
		jsonMsg(c, I18nWeb(c, "somethingWentWrong"), err)
		return
	}
	jsonObj(c, history, nil)
}

func (a *ClientExtrasController) setHistoryEnabled(c *gin.Context) {
	on, err := strconv.ParseBool(c.PostForm("enable"))
	if err == nil {
		err = a.service.SetHistoryEnabled(on)
	}
	a.done(c, err)
}
