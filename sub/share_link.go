package sub

import (
	"github.com/mhsanaei/3x-ui/v2/database/model"
	"github.com/mhsanaei/3x-ui/v2/web/controller"
)

// The panel cannot import this package (it would be a cycle), so the link
// generator is handed to it here.
func init() {
	controller.ClientShareLink = clientShareLink
}

func clientShareLink(inbound *model.Inbound, email string, host string) string {
	s := NewSubService(false, "-ieo")
	s.address = host
	if len(inbound.Listen) > 0 && inbound.Listen[0] == '@' {
		if listen, port, stream, err := s.getFallbackMaster(inbound.Listen, inbound.StreamSettings); err == nil {
			inbound.Listen, inbound.Port, inbound.StreamSettings = listen, port, stream
		}
	}
	return s.getLink(inbound, email)
}
