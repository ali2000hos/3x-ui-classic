package sub

import (
	"github.com/mhsanaei/3x-ui/v2/database/model"
	"github.com/mhsanaei/3x-ui/v2/tuic"
	"net"
	"net/url"
	"strconv"
	"strings"
)

func (s *SubService) genTUICLink(in *model.Inbound, email string) string {
	inst, ok := tuic.InstanceFromInbound(in)
	if !ok {
		return ""
	}
	for _, c := range inst.Clients {
		if c.Email != email {
			continue
		}
		q := url.Values{}
		q.Set("alpn", strings.Join(inst.ALPN, ","))
		q.Set("congestion_control", inst.CongestionControl)
		q.Set("udp_relay_mode", inst.UDPRelayMode)
		if inst.SNI != "" {
			q.Set("sni", inst.SNI)
		}
		host := strings.Trim(s.resolveInboundAddress(in), "[]")
		u := url.URL{Scheme: "tuic", User: url.UserPassword(c.UUID, c.Password), Host: net.JoinHostPort(host, strconv.Itoa(in.Port)), RawQuery: q.Encode(), Fragment: in.Remark}
		return u.String()
	}
	return ""
}
