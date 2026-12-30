package controller

import (
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/mhsanaei/3x-ui/v2/util/crypto"
	"github.com/mhsanaei/3x-ui/v2/web/entity"
	"github.com/mhsanaei/3x-ui/v2/web/service"
	"github.com/mhsanaei/3x-ui/v2/web/session"
	"github.com/mhsanaei/3x-ui/v2/web/websocket"

	"github.com/gin-gonic/gin"
)

// updateUserForm represents the form for updating user credentials.
type updateUserForm struct {
	OldUsername string `json:"oldUsername" form:"oldUsername"`
	OldPassword string `json:"oldPassword" form:"oldPassword"`
	NewUsername string `json:"newUsername" form:"newUsername"`
	NewPassword string `json:"newPassword" form:"newPassword"`

	TwoFactorCode string `json:"twoFactorCode" form:"twoFactorCode"`
}

// SettingController handles settings and user management operations.
type SettingController struct {
	settingService service.SettingService
	userService    service.UserService
	panelService   service.PanelService
	tokenMu        sync.Mutex
}

// NewSettingController creates a new SettingController and initializes its routes.
func NewSettingController(g *gin.RouterGroup) *SettingController {
	a := &SettingController{}
	a.initRouter(g)
	return a
}

// initRouter sets up the routes for settings management.
func (a *SettingController) initRouter(g *gin.RouterGroup) {
	g = g.Group("/setting")

	g.POST("/all", a.getAllSetting)
	g.POST("/tokens", a.tokens)
	g.POST("/defaultSettings", a.getDefaultSettings)
	g.POST("/update", a.updateSetting)
	g.POST("/updateUser", a.updateUser)
	g.POST("/restartPanel", a.restartPanel)
	g.GET("/getDefaultJsonConfig", a.getDefaultXrayConfig)
}

// getAllSetting retrieves all current settings.
func (a *SettingController) getAllSetting(c *gin.Context) {
	allSetting, err := a.settingService.GetAllSetting()
	if err != nil {
		jsonMsg(c, I18nWeb(c, "pages.settings.toasts.getSettings"), err)
		return
	}
	allSetting.TwoFactorToken = "" // checked here, never sent back
	jsonObj(c, allSetting, nil)
}

// getDefaultSettings retrieves the default settings based on the host.
func (a *SettingController) getDefaultSettings(c *gin.Context) {
	result, err := a.settingService.GetDefaultSettings(c.Request.Host)
	if err != nil {
		jsonMsg(c, I18nWeb(c, "pages.settings.toasts.getSettings"), err)
		return
	}
	jsonObj(c, result, nil)
}

// updateSetting updates all settings with the provided data.
func (a *SettingController) updateSetting(c *gin.Context) {
	form := &struct {
		entity.AllSetting
		TwoFactorCode string `json:"twoFactorCode" form:"twoFactorCode"`
	}{}
	err := c.ShouldBind(form)
	allSetting := &form.AllSetting
	if err != nil {
		jsonMsg(c, I18nWeb(c, "pages.settings.toasts.modifySettings"), err)
		return
	}
	err = a.settingService.CheckTwoFactorChange(allSetting, form.TwoFactorCode)
	// sessions opened without a second factor, or under another key, end here
	rearmed := false
	if err == nil && allSetting.TwoFactorEnable {
		enabled, _ := a.settingService.GetTwoFactorEnable()
		token, _ := a.settingService.GetTwoFactorToken()
		rearmed = !enabled || token != allSetting.TwoFactorToken
	}
	if err == nil {
		if prev, e := a.settingService.GetAllSetting(); e == nil {
			summary := fmt.Sprintf("panel port %d -> %d, subscription port %d -> %d, 2FA %t -> %t, panel TLS %t -> %t, subscription TLS %t -> %t, profiles changed %t",
				prev.WebPort, allSetting.WebPort, prev.SubPort, allSetting.SubPort, prev.TwoFactorEnable, allSetting.TwoFactorEnable,
				prev.WebCertFile != "", allSetting.WebCertFile != "", prev.SubCertFile != "", allSetting.SubCertFile != "", prev.SubJsonProfiles != allSetting.SubJsonProfiles)
			summary += auditChanges(prev.SubJsonProfiles, allSetting.SubJsonProfiles, "name", "inbounds", "filters", "rules", "strategy", "template", "localDNS", "remoteDNS", "chain", "test", "warp")
			summary += auditChanges(prev.SubJsonDns, allSetting.SubJsonDns, "servers", "hosts")
			summary += fmt.Sprintf(", JSON rules changed %t, Clash rules changed %t", prev.SubJsonRules != allSetting.SubJsonRules, prev.SubClashRules != allSetting.SubClashRules)
			c.Set("auditDiff", summary)
		}
		err = a.settingService.UpdateAllSetting(allSetting)
	}
	if err == nil && rearmed {
		user := session.GetLoginUser(c) // read before the revocation makes it stale
		if err = session.RevokeAll(); err == nil {
			err = session.SetLoginUser(c, user)
			websocket.GetHub().DisconnectAll()
		}
	}
	jsonMsg(c, I18nWeb(c, "pages.settings.toasts.modifySettings"), err)
}

// updateUser updates the current user's username and password.
func (a *SettingController) updateUser(c *gin.Context) {
	form := &updateUserForm{}
	err := c.ShouldBind(form)
	if err != nil {
		jsonMsg(c, I18nWeb(c, "pages.settings.toasts.modifySettings"), err)
		return
	}
	user := session.GetLoginUser(c)
	if user.Username != form.OldUsername || !crypto.CheckPasswordHash(user.Password, form.OldPassword) {
		jsonMsg(c, I18nWeb(c, "pages.settings.toasts.modifyUserError"), errors.New(I18nWeb(c, "pages.settings.toasts.originalUserPassIncorrect")))
		return
	}
	if form.NewUsername == "" || form.NewPassword == "" {
		jsonMsg(c, I18nWeb(c, "pages.settings.toasts.modifyUserError"), errors.New(I18nWeb(c, "pages.settings.toasts.userPassMustBeNotEmpty")))
		return
	}
	if err := a.settingService.VerifyTwoFactor(form.TwoFactorCode); err != nil {
		jsonMsg(c, I18nWeb(c, "pages.settings.toasts.modifyUserError"), err)
		return
	}
	err = a.userService.UpdateUser(user.Id, form.NewUsername, form.NewPassword)
	if err == nil {
		// the stored row, not a second hash of the password: bcrypt salts differ
		if user, err = a.userService.GetFirstUser(); err == nil {
			err = session.SetLoginUser(c, user)
		}
		websocket.GetHub().DisconnectAll()
	}
	jsonMsg(c, I18nWeb(c, "pages.settings.toasts.modifyUser"), err)
}

// restartPanel restarts the panel service after a delay.
func (a *SettingController) restartPanel(c *gin.Context) {
	err := a.panelService.RestartPanel(time.Second * 3)
	jsonMsg(c, I18nWeb(c, "pages.settings.restartPanelSuccess"), err)
}

// getDefaultXrayConfig retrieves the default Xray configuration.
func (a *SettingController) getDefaultXrayConfig(c *gin.Context) {
	defaultJsonConfig, err := a.settingService.GetDefaultXrayConfig()
	if err != nil {
		jsonMsg(c, I18nWeb(c, "pages.settings.toasts.getSettings"), err)
		return
	}
	jsonObj(c, defaultJsonConfig, nil)
}

// tokens shares the named CLI tokens. Never serialize the stored hashes.
func (a *SettingController) tokens(c *gin.Context) {
	c.Header("Cache-Control", "no-store")
	if strings.HasPrefix(c.GetHeader("Authorization"), "Bearer ") || securePanelCookie(c) == "" {
		c.AbortWithStatus(http.StatusForbidden)
		return
	}
	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, 4096)
	var cmd struct {
		Action string `form:"action" binding:"required"`
		Name   string `form:"name"`
		Scope  string `form:"scope"`
		Days   *int   `form:"days"`
	}
	if c.ContentType() != "application/x-www-form-urlencoded" || c.ShouldBind(&cmd) != nil {
		jsonObj(c, nil, errors.New("invalid token command"))
		return
	}
	// Named tokens share one settings row, so serialize read-modify-write.
	a.tokenMu.Lock()
	defer a.tokenMu.Unlock()
	s := &a.settingService
	var secret string
	var err error
	switch cmd.Action {
	case "list":
		c.Set("auditRead", true)
		tokens, e := s.NamedAPITokens()
		rows := make([]gin.H, 0, len(tokens))
		for _, t := range tokens {
			rows = append(rows, gin.H{"name": t.Name, "scope": t.Scope, "disabled": t.Disabled, "expires": t.Expires})
		}
		jsonObj(c, rows, e)
		return
	case "create":
		if cmd.Days == nil || *cmd.Days < 1 {
			jsonObj(c, nil, errors.New("choose a lifetime of 1 to 3650 days"))
			return
		}
		secret, err = s.NewNamedAPIToken(cmd.Name, cmd.Scope, *cmd.Days)
	case "rotate":
		secret, err = s.RotateNamedAPIToken(cmd.Name)
	case "enable", "disable":
		err = s.SetAPITokenEnabled(cmd.Name, cmd.Action == "enable")
	case "scope":
		err = s.SetAPITokenScope(cmd.Name, cmd.Scope)
	case "revoke":
		err = s.RevokeNamedAPIToken(cmd.Name)
	default:
		jsonObj(c, nil, errors.New("invalid token action"))
		return
	}
	c.Set("auditAction", "token-"+cmd.Action)
	if err != nil {
		jsonObj(c, nil, errors.New("could not update API token"))
		return
	}
	jsonObj(c, secret, nil)
}
