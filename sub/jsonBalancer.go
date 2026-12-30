package sub

import (
	"encoding/json"
	"fmt"
	"maps"
	"slices"

	"github.com/mhsanaei/3x-ui/v2/util/json_util"
	"github.com/mhsanaei/3x-ui/v2/web/entity"
)

// jsonBalancer is the admin's load balancing profile (after upstream v3.13.0,
// which keeps a table of them; here there is one, in a setting).
type jsonBalancer struct {
	probe    *entity.SubProbe
	Strategy string             `json:"strategy"`
	Remarks  string             `json:"remarks"`
	Weights  map[string]float64 `json:"weights"` // by inbound remark, for leastLoad; higher is used less
}

type balancerMember struct {
	inbound string
	config  json_util.RawMessage
}

func parseJsonBalancer(text string) *jsonBalancer {
	var b jsonBalancer
	if json.Unmarshal([]byte(text), &b) != nil ||
		!slices.Contains([]string{"random", "roundRobin", "leastPing", "leastLoad"}, b.Strategy) {
		return nil
	}
	if b.Remarks == "" {
		b.Remarks = "Balancer"
	}
	return &b
}

// balancerConfig puts the proxy of every config behind one balancer. It needs two.
func (s *SubJsonService) balancerConfig(members []balancerMember) json_util.RawMessage {
	b := s.balancer
	if b == nil || len(members) < 2 {
		return nil
	}
	const prefix = "proxy-"
	var outbounds []any
	var costs []any
	weighted := false
	for _, member := range members {
		var config struct {
			Outbounds []map[string]any `json:"outbounds"`
		}
		if json.Unmarshal(member.config, &config) != nil || len(config.Outbounds) == 0 ||
			config.Outbounds[0]["tag"] != "proxy" {
			continue
		}
		proxy := config.Outbounds[0]
		tag := fmt.Sprintf("%s%d", prefix, len(outbounds)+1)
		proxy["tag"] = tag
		outbounds = append(outbounds, proxy)
		cost := 1.0
		if weight := b.Weights[member.inbound]; weight > 0 {
			cost, weighted = weight, true
		}
		// anchored: a plain match is a substring, so proxy-1 would also take proxy-10
		costs = append(costs, map[string]any{"regexp": true, "match": "^" + tag + "$", "value": cost})
	}
	if len(outbounds) < 2 {
		return nil
	}
	for _, outbound := range s.defaultOutbounds {
		outbounds = append(outbounds, outbound)
	}

	strategy := map[string]any{"type": b.Strategy}
	if b.Strategy == "leastLoad" && weighted {
		strategy["settings"] = map[string]any{"costs": costs}
	}
	balancer := map[string]any{"tag": "balancer", "selector": []string{prefix}, "strategy": strategy}

	routing, _ := s.configJson["routing"].(map[string]any)
	routing = maps.Clone(routing)
	baseRules, _ := routing["rules"].([]any)
	rules := make([]any, 0, len(baseRules))
	for _, rule := range baseRules {
		if m, ok := rule.(map[string]any); ok && m["outboundTag"] == "proxy" {
			m = maps.Clone(m)
			delete(m, "outboundTag")
			m["balancerTag"] = "balancer"
			rule = m
		}
		rules = append(rules, rule)
	}
	routing["rules"], routing["balancers"] = rules, []any{balancer}

	config := maps.Clone(s.configJson)
	config["remarks"], config["outbounds"], config["routing"] = b.Remarks, outbounds, routing
	if b.Strategy == "leastPing" || b.Strategy == "leastLoad" { // the core needs probes for these
		balancer["fallbackTag"] = prefix + "1"
		ping := map[string]any{
			"destination": "https://www.google.com/generate_204",
			"interval":    "1m",
			"sampling":    2,
			"timeout":     "5s",
			"httpMethod":  "HEAD",
		}
		if q := b.probe; q != nil {
			if q.URL != "" {
				ping["destination"] = q.URL
			}
			if q.Interval > 0 {
				ping["interval"] = fmt.Sprintf("%ds", q.Interval)
			}
			if q.Timeout > 0 {
				ping["timeout"] = fmt.Sprintf("%ds", q.Timeout)
			}
		}
		config["burstObservatory"] = map[string]any{"subjectSelector": []string{prefix}, "pingConfig": ping}
	}
	out, _ := json.MarshalIndent(config, "", "  ")
	return out
}
