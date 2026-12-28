package sub

import (
	"slices"
	"strconv"
	"strings"

	"github.com/mhsanaei/3x-ui/v2/database/model"
	"github.com/mhsanaei/3x-ui/v2/logger"
)

// dropExcluded removes the inbounds the admin keeps out of subscriptions.
func (s *SubService) dropExcluded(inbounds []*model.Inbound) []*model.Inbound {
	list, err := s.settingService.GetSubExcludeInbounds()
	if err != nil {
		logger.Warning("sub: get subExcludeInbounds failed:", err)
	}
	if list == "" {
		return inbounds
	}
	excluded := map[string]bool{}
	for _, id := range strings.Split(list, ",") {
		excluded[strings.TrimSpace(id)] = true
	}
	return slices.DeleteFunc(inbounds, func(in *model.Inbound) bool { return excluded[strconv.Itoa(in.Id)] })
}
