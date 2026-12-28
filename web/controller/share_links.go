package controller

import (
	"cmp"
	"errors"
	"net"
	"strconv"
	"strings"

	"github.com/mhsanaei/3x-ui/v2/database/model"
	"github.com/mhsanaei/3x-ui/v2/web/service"
	"github.com/mhsanaei/3x-ui/v2/web/session"

	"github.com/gin-gonic/gin"
)

// ShareLink is one link of a client and the name it carries.
type ShareLink struct {
	Email  string `json:"email"`
	Remark string `json:"remark"`
	Link   string `json:"link"`
}

// The sub package builds the links and sets these, as it does ClientShareLink.
var (
	// ClientShareLinks builds the links of one client of an inbound, or of all if email is "".
	ClientShareLinks func(inbound *model.Inbound, email string, host string) []ShareLink
	// SubShareLinks returns the links the subscription of subId serves.
	SubShareLinks func(subId string, host string) ([]string, error)
)

// linkHost is the address put into links of inbounds that listen on any address.
func linkHost(c *gin.Context) string {
	host := c.Query("host")
	if host == "" {
		var err error
		if host, _, err = net.SplitHostPort(c.Request.Host); err != nil {
			host = c.Request.Host
		}
	}
	host = strings.Trim(host, "[]")
	settings := service.SettingService{}
	subDomain, _ := settings.GetSubDomain()
	webDomain, _ := settings.GetWebDomain()
	if chosen := publicHost(host, subDomain, webDomain); chosen != host || !internalHost(host) {
		return chosen
	}
	return cmp.Or(settings.SharePublicIP(), host)
}

// publicHost swaps the address of a panel opened through a tunnel, which no client can
// dial, for a configured domain.
func publicHost(host, subDomain, webDomain string) string {
	if !internalHost(host) {
		return host
	}
	return cmp.Or(subDomain, webDomain, host)
}

// getShareLinks is what the panel shows and copies: the links of the inbound "id",
// of one client if "email" is given.
func (a *InboundController) getShareLinks(c *gin.Context) {
	id, err := strconv.Atoi(c.Query("id"))
	if err != nil {
		jsonMsg(c, I18nWeb(c, "somethingWentWrong"), err)
		return
	}
	inbound, err := a.inboundService.GetInbound(id)
	if err == nil && inbound.UserId != session.GetLoginUser(c).Id {
		err = errors.New("no such inbound")
	}
	if err != nil {
		jsonMsg(c, I18nWeb(c, "somethingWentWrong"), err)
		return
	}
	jsonObj(c, append([]ShareLink{}, ClientShareLinks(inbound, c.Query("email"), linkHost(c))...), nil)
}

// getHappLink encrypts the subscription URL of "subId" for the Happ app.
func (a *InboundController) getHappLink(c *gin.Context) {
	link, err := happLink(c.PostForm("subId"), linkHost(c))
	if err != nil {
		jsonMsg(c, I18nWeb(c, "somethingWentWrong"), err)
		return
	}
	jsonObj(c, link, nil)
}

func happLink(subId string, host string) (string, error) {
	settingService := service.SettingService{}
	enabled, err := settingService.GetHappLinkEnable()
	if err != nil || !enabled || subId == "" {
		return "", service.ErrHappLinkUnavailable
	}
	// the same address the panel shows next to the client
	defaults, err := settingService.GetDefaultSettings(host)
	if err != nil {
		return "", err
	}
	values, _ := defaults.(map[string]any)
	base, _ := values["subURI"].(string)
	if on, _ := values["subEnable"].(bool); !on || base == "" {
		return "", service.ErrHappLinkUnavailable
	}
	return service.EncryptHappLink(base + subId)
}

// getSubLinks returns the links of a subscription.
func (a *InboundController) getSubLinks(c *gin.Context) {
	links, err := SubShareLinks(c.Param("subId"), linkHost(c))
	if err != nil {
		jsonMsg(c, I18nWeb(c, "somethingWentWrong"), err)
		return
	}
	jsonObj(c, links, nil)
}

// getClientLinks returns the links of one client.
func (a *InboundController) getClientLinks(c *gin.Context) {
	email := c.Param("email")
	inbounds, err := a.inboundService.GetInbounds(session.GetLoginUser(c).Id)
	if err != nil {
		jsonMsg(c, I18nWeb(c, "somethingWentWrong"), err)
		return
	}
	links := []string{}
	for _, inbound := range inbounds {
		for _, link := range ClientShareLinks(inbound, email, linkHost(c)) {
			links = append(links, link.Link)
		}
	}
	if len(links) == 0 {
		jsonMsg(c, I18nWeb(c, "somethingWentWrong"), errors.New("no such client"))
		return
	}
	jsonObj(c, links, nil)
}

func internalHost(host string) bool {
	ip := net.ParseIP(strings.Trim(host, "[]"))
	return strings.EqualFold(host, "localhost") || ip.IsLoopback() || ip.IsPrivate() || ip.IsUnspecified() || ip.IsLinkLocalUnicast()
}
