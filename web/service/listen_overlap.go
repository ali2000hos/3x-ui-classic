package service

import (
	"encoding/json"
	"net/netip"

	"github.com/mhsanaei/3x-ui/v2/database/model"
)

// bindAddr is a listen address plus sockopt.v6only. The core listens on "tcp"/"udp",
// so Go opens every wildcard, 0.0.0.0 included, for both families unless v6only is set.
type bindAddr struct {
	listen string
	v6only bool
}

func inboundBind(inbound *model.Inbound) bindAddr {
	var stream struct {
		Sockopt struct {
			V6Only bool `json:"v6only"`
		} `json:"sockopt"`
	}
	_ = json.Unmarshal([]byte(inbound.StreamSettings), &stream)
	return bindAddr{listen: model.ListenHost(inbound.Listen), v6only: stream.Sockopt.V6Only}
}

// listenOverlaps reports whether two listeners on one port would take the same address.
func listenOverlaps(a, b bindAddr) bool {
	if a.listen == b.listen {
		return true
	}
	familiesA, wildcardA := a.families()
	familiesB, wildcardB := b.families()
	// a Unix socket path has no family; a wildcard still refuses it, as before
	if familiesA == 0 || familiesB == 0 {
		return wildcardA || wildcardB
	}
	return (wildcardA || wildcardB) && familiesA&familiesB != 0
}

// families returns the address families a listen claims: 1 for IPv4, 2 for IPv6.
func (a bindAddr) families() (int, bool) {
	switch a.listen {
	case "", "0.0.0.0", "::", "::0":
		if a.v6only {
			return 2, true
		}
		return 3, true
	}
	ip, err := netip.ParseAddr(a.listen)
	switch {
	case err != nil:
		return 0, false
	case ip.Is4() || ip.Is4In6():
		return 1, false
	}
	return 2, false
}
