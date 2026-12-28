package sub

import (
	"encoding/json"
	"github.com/mhsanaei/3x-ui/v2/util/json_util"
	"github.com/mhsanaei/3x-ui/v2/web/entity"
	"maps"
	"slices"
)

type subProfile struct {
	entity.SubProfile
	remote *remoteRouting
}

func parseProfiles(text string) []subProfile {
	settings, err := entity.ParseSubProfiles(text)
	if err != nil {
		return nil
	}
	var result []subProfile
	for _, profile := range settings {
		p := subProfile{SubProfile: profile}
		if profile.Source != "" {
			p.remote = newRemoteRouting(profile.Source)
			p.remote.jsonRules = true
		}
		result = append(result, p)
	}
	return result
}
func (p subProfile) matches(remark string) bool {
	return len(p.Inbounds) == 0 || slices.Contains(p.Inbounds, remark)
}
func (p subProfile) apply(s *SubJsonService) *SubJsonService {
	local := *s
	local.configJson = maps.Clone(s.configJson)
	if len(p.DNS) > 0 {
		local.configJson["dns"] = p.DNS
	}
	rules := slices.Clone(p.Rules)
	if p.remote != nil {
		var extra []entity.SubRule
		if json.Unmarshal([]byte(p.remote.get()), &extra) == nil {
			rules = append(rules, extra...)
		}
	}
	if len(rules) > 0 {
		base, _ := s.configJson["routing"].(map[string]any)
		routing := maps.Clone(base)
		if routing == nil {
			routing = map[string]any{}
		}
		defaults, _ := routing["rules"].([]any)
		merged := make([]any, 0, len(rules)+len(defaults))
		for _, r := range rules {
			item := map[string]any{"type": "field", "outboundTag": r.Outbound}
			if len(r.Domain) > 0 {
				item["domain"] = r.Domain
			}
			if len(r.IP) > 0 {
				item["ip"] = r.IP
			}
			merged = append(merged, item)
		}
		routing["rules"] = append(merged, defaults...)
		local.configJson["routing"] = routing
	}
	return &local
}
func (s *SubJsonService) profileConfigs(members []balancerMember) []json_util.RawMessage {
	var result []json_util.RawMessage
	if base := s.balancerConfig(members); base != nil {
		result = append(result, base)
	}
	for _, profile := range s.profiles {
		if profile.Strategy == "" {
			continue
		}
		var selected []balancerMember
		for _, m := range members {
			if profile.matches(m.inbound) {
				selected = append(selected, m)
			}
		}
		if len(selected) < 2 {
			continue
		}
		local := profile.apply(s)
		local.balancer = &jsonBalancer{Strategy: profile.Strategy, Remarks: profile.Name, Weights: profile.Weights}
		if cfg := local.balancerConfig(selected); cfg != nil {
			result = append(result, cfg)
		}
	}
	return result
}
