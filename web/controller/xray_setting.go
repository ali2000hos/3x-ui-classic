package controller

import (
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"slices"
	"strconv"

	"github.com/mhsanaei/3x-ui/v2/database/model"
	"github.com/mhsanaei/3x-ui/v2/util/common"
	"github.com/mhsanaei/3x-ui/v2/web/service"

	"github.com/gin-gonic/gin"
)

// XraySettingController handles Xray configuration and settings operations.
type XraySettingController struct {
	XraySettingService service.XraySettingService
	SettingService     service.SettingService
	InboundService     service.InboundService
	OutboundService    service.OutboundService
	XrayService        service.XrayService
	WarpService        service.WarpService
	NordService        service.NordService
	PiaService         service.PiaService
}

// NewXraySettingController creates a new XraySettingController and initializes its routes.
func NewXraySettingController(g *gin.RouterGroup) *XraySettingController {
	a := &XraySettingController{}
	a.initRouter(g)
	return a
}

// initRouter sets up the routes for Xray settings management.
func (a *XraySettingController) initRouter(g *gin.RouterGroup) {
	g = g.Group("/xray")
	g.GET("/getDefaultJsonConfig", a.getDefaultXrayConfig)
	g.GET("/getOutboundsTraffic", a.getOutboundsTraffic)
	g.GET("/getXrayResult", a.getXrayResult)
	g.GET("/geo", a.geo)

	g.POST("/", a.getXraySetting)
	g.POST("/warp/:action", a.warp)
	g.GET("/exits", a.exits)
	g.POST("/exits/:action", a.changeExit)
	g.POST("/nord/:action", a.nord)
	g.POST("/pia/:action", a.pia)
	g.POST("/update", a.updateSetting)
	g.POST("/resetOutboundsTraffic", a.resetOutboundsTraffic)
	g.POST("/testOutbound", a.testOutbound)
	g.POST("/reverseLink", a.reverseLink)
	g.POST("/certPin", a.certPin)
	g.POST("/applyLive", a.applyLive)
}

// applyLive applies outbound and routing changes without restarting Xray.
func (a *XraySettingController) applyLive(c *gin.Context) {
	if err := a.XrayService.ApplyLive(); err != nil {
		jsonMsg(c, I18nWeb(c, "pages.xray.applyLive"), err)
		return
	}
	go a.XrayService.RefreshExits() // the address of an exit may be new to the core
	jsonMsg(c, I18nWeb(c, "pages.xray.applyLiveDone"), nil)
}

// geo lists the geo files, their categories, or the entries of one category.
func (a *XraySettingController) geo(c *gin.Context) {
	view, err := service.BrowseGeo(c.Query("file"), c.Query("code"), c.Query("query"))
	if err != nil {
		jsonMsg(c, I18nWeb(c, "somethingWentWrong"), err)
		return
	}
	jsonObj(c, view, nil)
}

// ClientShareLink builds a client's share link; the sub package sets it.
var ClientShareLink func(inbound *model.Inbound, email string, host string) string

// reverseLink returns the link a bridge server pastes to open a reverse tunnel.
func (a *XraySettingController) reverseLink(c *gin.Context) {
	id, err := strconv.Atoi(c.PostForm("inboundId"))
	if err != nil {
		jsonMsg(c, I18nWeb(c, "somethingWentWrong"), err)
		return
	}
	inbound, err := a.InboundService.GetInbound(id)
	if err != nil {
		jsonMsg(c, I18nWeb(c, "somethingWentWrong"), err)
		return
	}
	email := c.PostForm("email")
	clients, err := a.InboundService.GetClients(inbound)
	if err != nil || !slices.ContainsFunc(clients, func(client model.Client) bool {
		return client.Email == email && client.Reverse != nil
	}) {
		jsonMsg(c, I18nWeb(c, "somethingWentWrong"), common.NewError("no tunnel client:", email))
		return
	}
	host, _, err := net.SplitHostPort(c.Request.Host)
	if err != nil {
		host = c.Request.Host
	}
	jsonObj(c, ClientShareLink(inbound, email, host), nil)
}

// certPin fetches the certificate hash of the server an outbound points at.
func (a *XraySettingController) certPin(c *gin.Context) {
	pin, err := service.CertPin(c.PostForm("address"), c.PostForm("port"), c.PostForm("serverName"))
	if err != nil {
		jsonMsg(c, I18nWeb(c, "somethingWentWrong"), err)
		return
	}
	jsonObj(c, pin, nil)
}

// getXraySetting retrieves the Xray configuration template, inbound tags, and outbound test URL.
func (a *XraySettingController) getXraySetting(c *gin.Context) {
	xraySetting, err := a.SettingService.GetXrayConfigTemplate()
	if err != nil {
		jsonMsg(c, I18nWeb(c, "pages.settings.toasts.getSettings"), err)
		return
	}
	// Older versions of this handler embedded the raw DB value as
	// `xraySetting` in the response without checking if the value
	// already had that wrapper shape. When the frontend saved it
	// back through the textarea verbatim, the wrapper got persisted
	// and every subsequent save nested another layer, which is what
	// eventually produced the blank Xray Settings page in #4059.
	// Strip any such wrapper here, and heal the DB if we found one so
	// the next read is O(1) instead of climbing the same pile again.
	if unwrapped := service.UnwrapXrayTemplateConfig(xraySetting); unwrapped != xraySetting {
		if saveErr := a.XraySettingService.SaveXraySetting(unwrapped, ""); saveErr == nil {
			xraySetting = unwrapped
		} else {
			// Don't fail the read — just serve the unwrapped value
			// and leave the DB healing for a later save.
			xraySetting = unwrapped
		}
	}
	inboundTags, err := a.InboundService.GetInboundTags()
	if err != nil {
		jsonMsg(c, I18nWeb(c, "pages.settings.toasts.getSettings"), err)
		return
	}
	clientReverseTags, err := a.InboundService.GetClientReverseTags()
	if err != nil {
		clientReverseTags = "[]"
	}
	clientEmails, err := a.InboundService.GetClientEmails()
	if err != nil {
		clientEmails = "[]"
	}
	outboundTestUrl, _ := a.SettingService.GetXrayOutboundTestUrl()
	if outboundTestUrl == "" {
		outboundTestUrl = "https://www.google.com/generate_204"
	}
	xrayResponse := map[string]any{
		"xraySetting":       json.RawMessage(xraySetting),
		"revision":          service.XrayTemplateRevision(xraySetting),
		"inboundTags":       json.RawMessage(inboundTags),
		"clientReverseTags": json.RawMessage(clientReverseTags),
		"clientEmails":      json.RawMessage(clientEmails),
		"outboundTestUrl":   outboundTestUrl,
	}
	result, err := json.Marshal(xrayResponse)
	if err != nil {
		jsonMsg(c, I18nWeb(c, "pages.settings.toasts.getSettings"), err)
		return
	}
	jsonObj(c, string(result), nil)
}

// updateSetting updates the Xray configuration settings.
func (a *XraySettingController) updateSetting(c *gin.Context) {
	xraySetting := c.PostForm("xraySetting")
	if prior, e := a.SettingService.GetXrayConfigTemplate(); e == nil {
		c.Set("auditDiff", "Xray"+auditGraph(prior, xraySetting, ""))
	}
	if err := a.XraySettingService.SaveXraySetting(xraySetting, c.PostForm("revision")); err != nil {
		jsonMsg(c, I18nWeb(c, "pages.settings.toasts.modifySettings"), err)
		return
	}
	outboundTestUrl := c.PostForm("outboundTestUrl")
	if outboundTestUrl == "" {
		outboundTestUrl = "https://www.google.com/generate_204"
	}
	_ = a.SettingService.SetXrayOutboundTestUrl(outboundTestUrl)
	jsonMsg(c, I18nWeb(c, "pages.settings.toasts.modifySettings"), nil)
}

// getDefaultXrayConfig retrieves the default Xray configuration.
func (a *XraySettingController) getDefaultXrayConfig(c *gin.Context) {
	defaultJsonConfig, err := a.SettingService.GetDefaultXrayConfig()
	if err != nil {
		jsonMsg(c, I18nWeb(c, "pages.settings.toasts.getSettings"), err)
		return
	}
	jsonObj(c, defaultJsonConfig, nil)
}

// getXrayResult retrieves the current Xray service result.
func (a *XraySettingController) getXrayResult(c *gin.Context) {
	jsonObj(c, a.XrayService.GetXrayResult(), nil)
}

// exits lists the exits that are fed by a subscription, with what was measured.
func (a *XraySettingController) exits(c *gin.Context) {
	c.Header("Cache-Control", "no-store")
	subs, err := a.XrayService.ExitSubs()
	exits, listErr := a.XrayService.Exits()
	users, usersErr := a.XrayService.ExitUsers()
	used, limit := a.XrayService.ExitTestMeter()
	hint, hintErr := a.SettingService.GetExitDirectHint()
	jsonObj(c, gin.H{"subs": subs, "exits": exits, "users": users, "addresses": service.ServerAddresses(), "testUsedMB": used, "testLimitMB": limit, "directHint": hint}, errors.Join(err, listErr, usersErr, hintErr))
}

func (a *XraySettingController) changeExit(c *gin.Context) {
	var err error
	switch c.Param("action") {
	case "refresh":
		err = a.XrayService.RefreshExit(c.PostForm("id"))
	case "check":
		usable, skipped, err := a.XrayService.CheckExitLink(c.PostForm("url"))
		jsonObj(c, gin.H{"usable": usable, "skipped": skipped}, err)
		return
	case "choose": // without a key the panel chooses again
		err = a.XrayService.ChooseExit(c.PostForm("id"), c.PostForm("key"))
	case "limit":
		var mb int
		if mb, err = strconv.Atoi(c.PostForm("mb")); err == nil {
			err = a.SettingService.SetExitTestDailyMB(mb)
		}
	case "hideHint":
		err = a.SettingService.HideExitDirectHint()
	default:
		c.Status(http.StatusNotFound)
		return
	}
	jsonObj(c, nil, err)
}

// warp handles Warp-related operations based on the action parameter.
func (a *XraySettingController) warp(c *gin.Context) {
	action := c.Param("action")
	var resp string
	var err error
	switch action {
	case "scan":
		jsonObj(c, a.WarpService.StartScan(c.PostForm("useLive") == "true"), nil)
		return
	case "scanStatus":
		c.Set("auditRead", true)
		jsonObj(c, a.WarpService.ScanStatus(), nil)
		return
	case "data":
		c.Set("auditRead", true)
		resp, err = a.WarpService.GetWarpData()
	case "del":
		err = a.WarpService.DelWarpData()
	case "config":
		c.Set("auditRead", true)
		resp, err = a.WarpService.GetWarpConfig()
	case "reg":
		skey := c.PostForm("privateKey")
		pkey := c.PostForm("publicKey")
		resp, err = a.WarpService.RegWarp(skey, pkey)
	case "license":
		license := c.PostForm("license")
		resp, err = a.WarpService.SetWarpLicense(license)
	case "rotate":
		var changed bool
		if changed, err = a.WarpService.ChangeIP(); changed {
			a.XrayService.SetToNeedRestart()
		}
	case "schedule":
		// without "days" it only reads the schedule
		if value, set := c.GetPostForm("days"); set {
			var days int
			if days, err = strconv.Atoi(value); err == nil {
				err = a.WarpService.SetRotateDays(days)
			}
		}
		if err == nil {
			var days int
			days, err = a.WarpService.RotateDays()
			resp = strconv.Itoa(days)
		}
	}

	jsonObj(c, resp, err)
}

// nord handles NordVPN-related operations based on the action parameter.
func (a *XraySettingController) nord(c *gin.Context) {
	action := c.Param("action")
	var resp string
	var err error
	switch action {
	case "countries":
		c.Set("auditRead", true)
		resp, err = a.NordService.GetCountries()
	case "servers":
		c.Set("auditRead", true)
		countryId := c.PostForm("countryId")
		resp, err = a.NordService.GetServers(countryId)
	case "reg":
		token := c.PostForm("token")
		resp, err = a.NordService.GetCredentials(token)
	case "setKey":
		key := c.PostForm("key")
		resp, err = a.NordService.SetKey(key)
	case "data":
		c.Set("auditRead", true)
		resp, err = a.NordService.GetNordData()
	case "del":
		err = a.NordService.DelNordData()
	}

	jsonObj(c, resp, err)
}

// pia lists PIA's regions, or builds a WireGuard outbound for an account.
func (a *XraySettingController) pia(c *gin.Context) {
	var obj any
	var err error
	switch c.Param("action") {
	case "regions":
		c.Set("auditRead", true)
		obj, err = a.PiaService.Regions()
	case "outbound":
		obj, err = a.PiaService.Outbound(c.PostForm("username"), c.PostForm("password"), c.PostForm("region"), c.PostForm("ca"))
	}
	if err != nil {
		jsonMsg(c, I18nWeb(c, "somethingWentWrong"), err)
		return
	}
	jsonObj(c, obj, nil)
}

// getOutboundsTraffic retrieves the traffic statistics for outbounds.
func (a *XraySettingController) getOutboundsTraffic(c *gin.Context) {
	outboundsTraffic, err := a.OutboundService.GetOutboundsTraffic()
	if err != nil {
		jsonMsg(c, I18nWeb(c, "pages.settings.toasts.getOutboundTrafficError"), err)
		return
	}
	jsonObj(c, outboundsTraffic, nil)
}

// resetOutboundsTraffic resets the traffic statistics for the specified outbound tag.
func (a *XraySettingController) resetOutboundsTraffic(c *gin.Context) {
	tag := c.PostForm("tag")
	err := a.OutboundService.ResetOutboundTraffic(tag)
	if err != nil {
		jsonMsg(c, I18nWeb(c, "pages.settings.toasts.resetOutboundTrafficError"), err)
		return
	}
	jsonObj(c, "", nil)
}

// testOutbound tests an outbound configuration and returns the delay/response time.
// Optional form "mode": "tcp" only times a connection to the outbound's server.
// Optional form "allOutbounds": JSON array of all outbounds; used to resolve sockopt.dialerProxy dependencies.
func (a *XraySettingController) testOutbound(c *gin.Context) {
	outboundJSON := c.PostForm("outbound")
	allOutboundsJSON := c.PostForm("allOutbounds")

	if outboundJSON == "" {
		jsonMsg(c, I18nWeb(c, "somethingWentWrong"), common.NewError("outbound parameter is required"))
		return
	}

	// Only the saved destination is eligible, including for the explicit upload test.
	testURL, err := a.SettingService.GetXrayOutboundTestUrl()
	if err != nil || c.PostForm("expectedURL") != "" && testURL != c.PostForm("expectedURL") {
		jsonMsg(c, "", common.NewError("Saved test target unavailable or changed"))
		return
	}
	result := a.OutboundService.ProbeOutbound(c.Request.Context(), outboundJSON, testURL, allOutboundsJSON, c.PostForm("mode"))
	jsonObj(c, result, nil)
}
