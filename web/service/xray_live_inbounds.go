package service

import (
	"encoding/json"

	"github.com/mhsanaei/3x-ui/v2/logger"
	"github.com/mhsanaei/3x-ui/v2/xray"
)

// RecordLiveInbounds keeps the running config, and config.json, true after inbounds were
// changed through the core's API. A change that asked for a restart is left to it.
func (s *XrayService) RecordLiveInbounds() {
	lock.Lock()
	defer lock.Unlock()
	if !s.IsXrayRunning() || isNeedXrayRestart.Load() {
		return
	}
	template, err := s.settingService.GetXrayConfigTemplate()
	if err != nil {
		return
	}
	var fromTemplate xray.Config
	if json.Unmarshal([]byte(template), &fromTemplate) != nil {
		return
	}
	wanted, err := s.GetXrayConfig()
	if err != nil {
		return
	}
	// the template's own inbounds never change through the API
	templateTags := map[string]bool{}
	for _, inbound := range fromTemplate.InboundConfigs {
		templateTags[inbound.Tag] = true
	}
	running := p.GetConfig()
	next := *running
	next.InboundConfigs = mergeLiveInbounds(running.InboundConfigs, wanted.InboundConfigs, templateTags)
	if next.Equals(running) {
		return
	}
	if err := p.Applied(&next); err != nil {
		logger.Warning("writing the Xray config failed:", err)
	}
}

func mergeLiveInbounds(running, wanted []xray.InboundConfig, templateTags map[string]bool) []xray.InboundConfig {
	var merged []xray.InboundConfig
	for _, inbound := range running {
		if templateTags[inbound.Tag] {
			merged = append(merged, inbound)
		}
	}
	for _, inbound := range wanted {
		if !templateTags[inbound.Tag] {
			merged = append(merged, inbound)
		}
	}
	return merged
}
