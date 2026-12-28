package service

import (
	"strings"
	"sync/atomic"

	"github.com/mhsanaei/3x-ui/v2/logger"
	"github.com/mhsanaei/3x-ui/v2/xray"
)

var recordPending atomic.Bool

// RecordLiveInbounds rewrites config.json after inbounds were changed through the core's
// API. Only the file: the snapshot that restart decisions compare against stays as the
// core was started, so this can never hide a change the core has not taken.
func (s *XrayService) RecordLiveInbounds() {
	// one waiting writer is enough: it reads whatever is saved by the time it runs
	if !recordPending.CompareAndSwap(false, true) {
		return
	}
	lock.Lock()
	defer lock.Unlock()
	recordPending.Store(false)
	if !s.IsXrayRunning() || isNeedXrayRestart.Load() {
		return
	}
	// without the traffic pass: disabling spent clients belongs to the traffic job
	wanted, err := s.buildXrayConfig()
	if err != nil {
		return
	}
	next := *p.GetConfig()
	next.InboundConfigs = mergeLiveInbounds(next.InboundConfigs, wanted.InboundConfigs)
	if err := p.WriteSnapshot(&next); err != nil {
		logger.Warning("writing the Xray config failed:", err)
	}
}

// mergeLiveInbounds takes the panel's own inbounds ("inbound-...") from wanted and leaves
// the rest, which the API never touches, as they are running.
func mergeLiveInbounds(running, wanted []xray.InboundConfig) []xray.InboundConfig {
	var merged []xray.InboundConfig
	for _, inbound := range running {
		if !strings.HasPrefix(inbound.Tag, "inbound-") {
			merged = append(merged, inbound)
		}
	}
	for _, inbound := range wanted {
		if strings.HasPrefix(inbound.Tag, "inbound-") {
			merged = append(merged, inbound)
		}
	}
	return merged
}
