package service

import (
	"encoding/json"
	"errors"

	"github.com/mhsanaei/3x-ui/v2/util/json_util"
)

// tracksOnlineIPs says whether the policy makes the core keep the addresses of live
// connections (statsUserOnline, off unless switched on in the Xray settings).
func tracksOnlineIPs(policy json_util.RawMessage) bool {
	var parsed struct {
		Levels map[string]struct {
			StatsUserOnline bool `json:"statsUserOnline"`
		} `json:"levels"`
	}
	return json.Unmarshal(policy, &parsed) == nil && parsed.Levels["0"].StatsUserOnline
}

// OnlineClientIPs returns the live source addresses of every client from the running core.
func (s *XrayService) OnlineClientIPs() (map[string]map[string]int64, error) {
	if !s.IsXrayRunning() {
		return nil, errors.New("xray is not running")
	}
	process := currentCore()
	config := process.GetConfig()
	// without "stats" the core collects nothing and answers with an empty list
	if !tracksOnlineIPs(config.Policy) || len(config.Stats) == 0 {
		return nil, errors.New("the core does not track online IPs")
	}
	api := s.xrayAPI
	if err := api.Init(process.GetAPIPort()); err != nil {
		return nil, err
	}
	defer api.Close()
	return api.GetOnlineIPs()
}
