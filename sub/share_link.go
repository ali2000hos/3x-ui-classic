package sub

import (
	"encoding/base64"
	"encoding/json"
	"net/url"
	"slices"
	"strings"

	"github.com/mhsanaei/3x-ui/v2/database/model"
	"github.com/mhsanaei/3x-ui/v2/logger"
	"github.com/mhsanaei/3x-ui/v2/web/controller"
	"github.com/mhsanaei/3x-ui/v2/web/service"
)

// The panel cannot import this package (it would be a cycle), so the link
// generator is handed to it here.
func init() {
	controller.ClientShareLink = clientShareLink
	controller.ClientShareLinks = clientShareLinks
	controller.SubShareLinks = subShareLinks
	service.FetchShareLinks = func(address string) ([]string, error) { return fetchExternal(address, externalUserAgent) }
}

func panelShareService() *SubService {
	s := NewSubService(false, "-ieo")
	if enabled, err := s.settingService.GetSubSIP022(); err == nil {
		s.sip022 = enabled
	}
	return s
}

func clientShareLink(inbound *model.Inbound, email string, host string) string {
	s := panelShareService()
	s.address = host
	s.throughFallback(inbound)
	return strings.Join(s.clientLinks(inbound, email, new(exitNames)), "\n")
}

// clientLinks returns the links of one client, with destinations one for each of them.
func (s *SubService) clientLinks(inbound *model.Inbound, email string, exits *exitNames) (links []string) {
	entries := []destinationEntry{{inbound: inbound}}
	if clients, err := subscriptionClients(inbound); err == nil {
		if i := slices.IndexFunc(clients, func(c model.Client) bool { return c.Email == email }); i >= 0 {
			entries = destinations(inbound, clients[i], exits)
		}
	}
	for _, entry := range entries {
		if link := s.safeLink(entry.inbound, email); link != "" {
			links = append(links, strings.Split(link, "\n")...)
		}
	}
	return links
}

// throughFallback gives an inbound behind a fallback the address and TLS of its master.
func (s *SubService) throughFallback(inbound *model.Inbound) {
	if len(inbound.Listen) > 0 && inbound.Listen[0] == '@' {
		if listen, port, stream, err := s.getFallbackMaster(inbound.Listen, inbound.StreamSettings); err == nil && port > 0 {
			inbound.Listen, inbound.Port, inbound.StreamSettings = listen, port, stream
		}
	}
}

func clientShareLinks(inbound *model.Inbound, email string, host string) []controller.ShareLink {
	s := panelShareService()
	if model, err := s.settingService.GetRemarkModel(); err == nil && model != "" {
		s.remarkModel = model
	}
	s.address = host
	clients, err := subscriptionClients(inbound)
	if err != nil {
		return nil
	}
	var emails []string
	for _, client := range clients {
		if email == "" || client.Email == email {
			emails = append(emails, client.Email)
		}
	}
	// single-user Shadowsocks 2022 has one link and no client
	if email == "" && len(clients) == 0 && inbound.Protocol == model.Shadowsocks {
		emails = []string{""}
	}
	s.throughFallback(inbound)

	var links []controller.ShareLink
	var exits exitNames
	for _, email := range emails {
		for _, link := range s.clientLinks(inbound, email, &exits) {
			if link != "" {
				links = append(links, controller.ShareLink{Email: email, Remark: linkRemark(link), Link: link})
			}
		}
	}
	return links
}

// safeLink keeps one inbound with broken settings from failing a whole export.
func (s *SubService) safeLink(inbound *model.Inbound, email string) (link string) {
	defer func() {
		if r := recover(); r != nil {
			logger.Warningf("sub: unable to build the link of inbound %d: %v", inbound.Id, r)
			link = ""
		}
	}()
	return checkedLinks(s.getLink(inbound, email))
}

// linkRemark reads the name a link carries.
func linkRemark(link string) string {
	if body, ok := strings.CutPrefix(link, "vmess://"); ok {
		var obj struct {
			Ps string `json:"ps"`
		}
		raw, _ := base64.StdEncoding.DecodeString(body)
		_ = json.Unmarshal(raw, &obj)
		return obj.Ps
	}
	_, fragment, _ := strings.Cut(link, "#")
	if name, err := url.PathUnescape(fragment); err == nil {
		return name
	}
	return fragment
}

func subShareLinks(subId string, host string) ([]string, error) {
	s := panelShareService()
	if model, err := s.settingService.GetRemarkModel(); err == nil && model != "" {
		s.remarkModel = model
	}
	s.showInfo, _ = s.settingService.GetSubShowInfo()
	s.infoNode, _ = s.settingService.GetSubInfoNode()
	s.remarkTemplate, _ = s.settingService.GetSubRemarkTemplate()
	s.zone, _ = s.settingService.GetTimeLocation()
	subs, _, _, err := s.GetSubs(subId, host)
	if err != nil {
		return nil, err
	}
	links := []string{}
	for _, sub := range subs {
		links = append(links, strings.FieldsFunc(sub, func(r rune) bool { return r == '\n' })...)
	}
	return links, nil
}
