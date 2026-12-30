package service

import (
	"encoding/json"

	"github.com/mhsanaei/3x-ui/v2/database"
	"github.com/mhsanaei/3x-ui/v2/database/model"
)

// InboundOption is what a picker or the search box needs to know about an inbound.
type InboundOption struct {
	Id       int            `json:"id"`
	Tag      string         `json:"tag"`
	Protocol model.Protocol `json:"protocol"`
	Port     int            `json:"port"`
	Remark   string         `json:"remark"`
	Clients  []ClientOption `json:"clients"`
}

// ClientOption names a client without its credentials. Reverse marks one that carries a tunnel.
type ClientOption struct {
	Email   string               `json:"email"`
	Comment string               `json:"comment,omitempty"`
	Reverse *model.ClientReverse `json:"reverse,omitempty"`
}

// GetInboundOptions lists a user's inbounds without settings, secrets or traffic.
func (s *InboundService) GetInboundOptions(userId int) ([]InboundOption, error) {
	var inbounds []*model.Inbound
	err := database.GetDB().Model(model.Inbound{}).
		Select("id", "tag", "protocol", "port", "remark", "settings").
		Where("user_id = ?", userId).Find(&inbounds).Error
	if err != nil {
		return nil, err
	}
	options := make([]InboundOption, 0, len(inbounds))
	for _, inbound := range inbounds {
		option := InboundOption{Id: inbound.Id, Tag: inbound.Tag, Protocol: inbound.Protocol, Port: inbound.Port, Remark: inbound.Remark, Clients: []ClientOption{}}
		var settings struct {
			Clients []ClientOption `json:"clients"`
		}
		// an inbound without a client list just has none
		if json.Unmarshal([]byte(inbound.Settings), &settings) == nil {
			for _, client := range settings.Clients {
				if client.Email != "" || client.Reverse != nil {
					option.Clients = append(option.Clients, client)
				}
			}
		}
		options = append(options, option)
	}
	return options, nil
}

// settings can be large, and only these two need theirs read
const routedTagColumns = "tag, protocol, CASE WHEN protocol IN ('amneziawg', 'mtproto') THEN settings ELSE '' END AS settings"

// routedTags lists the inbounds whose traffic a routing rule can meet. AmneziaWG has no inbound
// of its own in Xray, but outside kernel mode its users arrive through a local one with its tag.
func routedTags(inbounds []*model.Inbound) []string {
	tags := []string{}
	for _, inbound := range inbounds {
		var awg struct {
			Server struct {
				KernelMode bool `json:"kernelMode"`
			} `json:"server"`
		}
		if inbound.Protocol == model.AmneziaWG {
			_ = json.Unmarshal([]byte(inbound.Settings), &awg)
		} else if inbound.OutsideXray() {
			continue
		}
		if !awg.Server.KernelMode {
			tags = append(tags, inbound.Tag)
		}
	}
	return tags
}
