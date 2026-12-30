package sub

import (
	"strconv"
	"strings"

	"github.com/gin-gonic/gin"
	"github.com/mhsanaei/3x-ui/v2/database/model"
	"github.com/mhsanaei/3x-ui/v2/web/service"
)

func (a *SUBController) trustProfiles(subID string, links []string) []int {
	for _, link := range links {
		if !strings.HasPrefix(link, "tt://") {
			continue
		}
		var ids []int
		ins, err := a.subService.getInboundsBySubId(subID)
		if err != nil {
			return nil
		}
		for _, in := range ins {
			if in.Protocol != model.TrustTunnel || !in.Enable {
				continue
			}
			clients, _ := subscriptionClients(in)
			for _, u := range clients {
				if u.SubID == subID && stillInService(u, a.subService.getClientTraffics(in.ClientStats, u.Email)) {
					ids = append(ids, in.Id)
					break
				}
			}
		}
		return ids
	}
	return nil
}

func (a *SUBController) trustDownload(c *gin.Context, value string) {
	id, err := strconv.Atoi(value)
	subID := c.Param("subid")
	if err != nil || id < 1 || subID == "" {
		c.Status(404)
		return
	}
	ins, err := a.subService.getInboundsBySubId(subID)
	if err != nil {
		c.Status(404)
		return
	}
	for _, in := range ins {
		if !in.Enable || in.Id != id || in.Protocol != model.TrustTunnel {
			continue
		}
		clients, _ := subscriptionClients(in)
		for _, u := range clients {
			if u.SubID != subID || !stillInService(u, a.subService.getClientTraffics(in.ClientStats, u.Email)) {
				continue
			}
			p, e := service.TrustProfile(in, u.Email)
			if e != nil {
				continue
			}
			raw, e := p.TOML()
			if e != nil {
				continue
			}
			c.Header("Cache-Control", "private, no-store")
			c.Header("Content-Disposition", "attachment; filename=trusttunnel.toml")
			c.Data(200, "application/octet-stream", []byte(raw))
			return
		}
	}
	c.Status(404)
}
