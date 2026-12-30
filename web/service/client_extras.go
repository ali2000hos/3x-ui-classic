package service

import (
	"net"
	"net/url"
	"slices"
	"strings"
	"unicode"

	"gorm.io/gorm"

	"github.com/mhsanaei/3x-ui/v2/database"
	"github.com/mhsanaei/3x-ui/v2/database/model"
	"github.com/mhsanaei/3x-ui/v2/util/common"
	"github.com/mhsanaei/3x-ui/v2/xray"
)

// What the panel keeps about a client outside the inbound settings is keyed by email.
// clientExtraTables lists those tables, so a rename or a delete reaches all of them.
// A function, not a variable: GORM writes updated values into the model it is given, and
// a shared one would narrow every later rename and delete to the previous client.
func clientExtraTables() []any {
	return []any{&model.ClientExternalLink{}, &model.ClientDeviceLimit{},
		&model.ClientUsagePeriod{}, &model.ClientChange{}}
}

// dropClientExtras forgets what was kept about deleted clients, so that a new client
// with one of these emails starts clean.
func dropClientExtras(tx *gorm.DB, emails ...string) error {
	for _, batch := range chunkStrings(uniqueNonEmptyStrings(emails), sqliteMaxVars) {
		for _, table := range clientExtraTables() {
			if err := tx.Where("email IN ?", batch).Delete(table).Error; err != nil {
				return err
			}
		}
	}
	return nil
}

func renameClientExtras(tx *gorm.DB, oldEmail, newEmail string) error {
	if oldEmail == "" || newEmail == "" || oldEmail == newEmail {
		return nil
	}
	if err := dropClientExtras(tx, newEmail); err != nil {
		return err
	}
	for _, table := range clientExtraTables() {
		if err := tx.Model(table).Where("email = ?", oldEmail).Update("email", newEmail).Error; err != nil {
			return err
		}
	}
	return nil
}

// requireClient refuses an email that no client has.
func requireClient(email string) error {
	var count int64
	err := database.GetDB().Model(xray.ClientTraffic{}).Where("email = ?", email).Count(&count).Error
	if err == nil && (email == "" || count == 0) {
		err = common.NewError("no such client:", email)
	}
	return err
}

// IsInternalIP reports an address that fetches of outside URLs must not reach.
func IsInternalIP(ip net.IP) bool { return isBlockedIP(ip) }

const (
	maxExternalLinks     = 20 // per client
	maxExternalLinkBytes = 8192
)

// The schemes of server share links. Anything else, such as an app's own deep link,
// would reach the subscriber's app as a command the admin never chose.
var shareLinkSchemes = []string{
	"vmess", "vless", "trojan", "ss", "ssr", "hysteria", "hysteria2", "hy2", "tuic",
	"wireguard", "wg", "tt", "mierus", "masque", "socks", "socks5", "anytls", "juicity", "naive+https",
}

// IsShareLink reports one line that names a server.
func IsShareLink(line string) bool {
	scheme, rest, found := strings.Cut(line, "://")
	return found && rest != "" && len(line) <= maxExternalLinkBytes &&
		slices.Contains(shareLinkSchemes, strings.ToLower(scheme)) &&
		strings.IndexFunc(line, unicode.IsControl) < 0
}

func checkExternalLink(link *model.ClientExternalLink) error {
	link.Value = strings.TrimSpace(link.Value)
	link.Remark = strings.TrimSpace(link.Remark)
	link.UserAgent = strings.TrimSpace(link.UserAgent)
	if len(link.Remark) > 256 || len(link.UserAgent) > 256 || strings.IndexFunc(link.UserAgent, unicode.IsControl) >= 0 {
		return common.NewError("name or User-Agent is not usable")
	}
	switch link.Kind {
	case model.ExternalLinkKindLink:
		if (link.Remark == "profile:warp" || link.Remark == "profile:wow") && !strings.HasPrefix(link.Value, "wireguard://") {
			return common.NewError("reserved WARP labels require a WireGuard link")
		}
		if !IsShareLink(link.Value) {
			return common.NewError("not a share link") // the text is not repeated: it holds credentials
		}
	case model.ExternalLinkKindSubscription:
		u, err := url.Parse(link.Value)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" || len(link.Value) > maxExternalLinkBytes {
			return common.NewError("a subscription must be an http or https URL")
		}
	default:
		return common.NewError("unknown kind of link")
	}
	return nil
}

// ClientExtrasService manages what is kept per client beside the inbound settings.
type ClientExtrasService struct{}

// Limit credential-bearing link operations to the authenticated administrator's clients.
func (s *ClientExtrasService) OwnedLinkClients(owner int, emails []string) ([]string, error) {
	var allowed []string
	if owner <= 0 || len(emails) == 0 {
		return nil, nil
	}
	err := database.GetDB().Table("client_traffics AS t").Joins("JOIN inbounds i ON i.id=t.inbound_id").Where("i.user_id=? AND t.email IN ?", owner, emails).Pluck("t.email", &allowed).Error
	return allowed, err
}

// ExternalLinks returns the links of the given clients, each client's in saved order.
func (s *ClientExtrasService) ExternalLinks(emails ...string) ([]model.ClientExternalLink, error) {
	links := []model.ClientExternalLink{}
	if len(emails) == 0 {
		return links, nil
	}
	err := database.GetDB().Where("email IN ?", emails).Order("email, id").Find(&links).Error
	return links, err
}

// SetExternalLinks replaces the links of a client.
func (s *ClientExtrasService) SetExternalLinks(email string, links []model.ClientExternalLink) error {
	if err := requireClient(email); err != nil {
		return err
	}
	if len(links) > maxExternalLinks {
		return common.NewError("too many links, the limit is", maxExternalLinks)
	}
	for i := range links {
		if err := checkExternalLink(&links[i]); err != nil {
			return err
		}
		links[i].Id, links[i].Email = 0, email
	}
	return database.GetDB().Transaction(func(tx *gorm.DB) error {
		if err := tx.Where("email = ?", email).Delete(&model.ClientExternalLink{}).Error; err != nil {
			return err
		}
		if len(links) == 0 {
			return nil
		}
		return tx.Create(&links).Error
	})
}

// AddExternalLink appends one link to several clients. It reports how many got it;
// unknown clients, those that have it and those at the limit are left alone.
func (s *ClientExtrasService) AddExternalLink(emails []string, link model.ClientExternalLink) (int, error) {
	if err := checkExternalLink(&link); err != nil {
		return 0, err
	}
	if link.Kind == model.ExternalLinkKindLink && (link.Remark == "profile:warp" || link.Remark == "profile:wow") {
		return 0, common.NewError("assign WARP credentials to one client at a time")
	}
	added := 0
	err := database.GetDB().Transaction(func(tx *gorm.DB) error {
		for _, email := range uniqueNonEmptyStrings(emails) {
			var clients int64
			if err := tx.Model(xray.ClientTraffic{}).Where("email = ?", email).Count(&clients).Error; err != nil {
				return err
			}
			var links []model.ClientExternalLink
			if err := tx.Where("email = ?", email).Find(&links).Error; err != nil {
				return err
			}
			has := slices.ContainsFunc(links, func(old model.ClientExternalLink) bool {
				return old.Kind == link.Kind && old.Value == link.Value
			})
			if clients == 0 || has || len(links) >= maxExternalLinks {
				continue
			}
			row := link
			row.Id, row.Email = 0, email
			if err := tx.Create(&row).Error; err != nil {
				return err
			}
			added++
		}
		return nil
	})
	return added, err
}
