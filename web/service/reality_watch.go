package service

import (
	"context"
	"encoding/json"
	"slices"
	"strings"

	"github.com/mhsanaei/3x-ui/v2/database"
	"github.com/mhsanaei/3x-ui/v2/database/model"
	"github.com/mhsanaei/3x-ui/v2/logger"
)

// An inbound that lists spare REALITY targets has its target checked; after this many
// failures in a row the first working spare takes its place.
const realityWatchFailLimit = 3

// RealityWatchService keeps the failure count of each watched inbound.
type RealityWatchService struct {
	fails map[int]int
}

// realityCheck says whether a target works, and under which name. Tests replace it.
var realityCheck = func(target, sni string) (ok, skip bool, name string) {
	tasks, err := realityScanTasks(target)
	if err != nil || len(tasks) != 1 || tasks[0].fromCIDR {
		return false, false, ""
	}
	task := tasks[0]
	task.sni = sni
	result := probeReality(context.Background(), task)
	if result.private { // a local target cannot be checked, so it is never replaced
		return false, true, ""
	}
	if !result.Feasible {
		return false, false, ""
	}
	return true, false, result.ServerNames[0]
}

// Check looks at every watched inbound and reports whether one was changed, which
// takes a restart of Xray to apply.
func (s *RealityWatchService) Check() (changed bool) {
	var inbounds []model.Inbound
	if err := database.GetDB().Where("enable = ?", true).Find(&inbounds).Error; err != nil {
		logger.Warning("REALITY watch:", err)
		return false
	}
	if s.fails == nil {
		s.fails = map[int]int{}
	}
	for _, inbound := range inbounds {
		var stream map[string]any
		if json.Unmarshal([]byte(inbound.StreamSettings), &stream) != nil || stream["security"] != "reality" {
			continue
		}
		reality, _ := stream["realitySettings"].(map[string]any)
		panelOnly, _ := reality["settings"].(map[string]any)
		spares, _ := panelOnly["fallbackTargets"].([]any)
		if len(spares) == 0 {
			delete(s.fails, inbound.Id)
			continue
		}
		key := "target"
		if _, ok := reality[key]; !ok {
			key = "dest" // the older name
		}
		target, _ := reality[key].(string)
		names, _ := reality["serverNames"].([]any)
		sni := ""
		if len(names) > 0 {
			sni, _ = names[0].(string)
		}
		if ok, skip, _ := realityCheck(target, sni); ok || skip {
			delete(s.fails, inbound.Id)
			continue
		}
		if s.fails[inbound.Id]++; s.fails[inbound.Id] < realityWatchFailLimit {
			continue
		}
		moved := false
		for _, item := range spares {
			spare, _ := item.(string)
			if spare = strings.TrimSpace(spare); spare == "" || spare == target {
				continue
			}
			ok, _, name := realityCheck(spare, "")
			if !ok {
				continue
			}
			if !strings.Contains(spare, ":") {
				spare += ":443"
			}
			// the new name goes first for new links; the old ones stay accepted
			kept := slices.DeleteFunc(names, func(n any) bool { return n == name })
			reality[key], reality["serverNames"] = spare, append([]any{name}, kept...)
			updated, err := json.MarshalIndent(stream, "", "  ")
			if err != nil {
				break
			}
			// not over an edit made while the targets were being checked
			result := database.GetDB().Model(model.Inbound{}).
				Where("id = ? AND stream_settings = ?", inbound.Id, inbound.StreamSettings).
				Update("stream_settings", string(updated))
			if result.Error == nil && result.RowsAffected == 1 {
				logger.Warningf("REALITY watch: inbound %s moved from target %s to %s", inbound.Tag, target, spare)
				changed, moved = true, true
				delete(s.fails, inbound.Id)
			}
			break
		}
		if !moved {
			logger.Warningf("REALITY watch: target %s of inbound %s fails and no spare works", target, inbound.Tag)
		}
	}
	return changed
}
