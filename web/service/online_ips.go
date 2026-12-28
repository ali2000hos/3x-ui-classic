package service

import (
	"encoding/json"
	"errors"

	"github.com/mhsanaei/3x-ui/v2/util/json_util"
)

// trackOnlineIPs makes the core keep the addresses of live connections, which the
// IP limit reads over the API. Only the generated config changes, and only when a
// client has a limit.
func trackOnlineIPs(policy json_util.RawMessage) json_util.RawMessage {
	parsed := map[string]any{}
	if len(policy) > 0 && json.Unmarshal(policy, &parsed) != nil {
		return policy
	}
	if parsed == nil {
		parsed = map[string]any{}
	}
	levels, _ := parsed["levels"].(map[string]any)
	if levels == nil {
		levels = map[string]any{}
		parsed["levels"] = levels
	}
	if _, ok := levels["0"]; !ok {
		levels["0"] = map[string]any{}
	}
	for _, raw := range levels {
		if level, ok := raw.(map[string]any); ok {
			level["statsUserOnline"] = true
		}
	}
	out, err := json.MarshalIndent(parsed, "", "  ")
	if err != nil {
		return policy
	}
	return out
}

func tracksOnlineIPs(policy json_util.RawMessage) bool {
	var parsed struct {
		Levels map[string]struct {
			StatsUserOnline bool `json:"statsUserOnline"`
		} `json:"levels"`
	}
	return json.Unmarshal(policy, &parsed) == nil && parsed.Levels["0"].StatsUserOnline
}

// ErrOnlineIPsNotTracked means the running core was started before any client had a limit.
var ErrOnlineIPsNotTracked = errors.New("the running core does not track online IPs")

// OnlineClientIPs returns the live source addresses of every client from the running core.
func (s *XrayService) OnlineClientIPs() (map[string]map[string]int64, error) {
	if !s.IsXrayRunning() {
		return nil, errors.New("xray is not running")
	}
	process := p
	if !tracksOnlineIPs(process.GetConfig().Policy) {
		return nil, ErrOnlineIPsNotTracked
	}
	api := s.xrayAPI
	if err := api.Init(process.GetAPIPort()); err != nil {
		return nil, err
	}
	defer api.Close()
	return api.GetOnlineIPs()
}
