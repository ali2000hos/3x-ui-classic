package entity

import (
	"encoding/json"
	"fmt"
	"net/url"
	"slices"
	"strings"
)

// Profiles match exact inbound remarks. They only affect existing subscription members.
type SubProfile struct {
	Name     string             `json:"name"`
	Inbounds []string           `json:"inbounds"`
	Strategy string             `json:"strategy"`
	Weights  map[string]float64 `json:"weights"`
	DNS      map[string]any     `json:"dns"`
	Rules    []SubRule          `json:"rules"`
	Source   string             `json:"source"`
}
type SubRule struct {
	Outbound string   `json:"outboundTag"`
	Domain   []string `json:"domain,omitempty"`
	IP       []string `json:"ip,omitempty"`
}

func ValidateSubRules(rules []SubRule) error {
	for _, r := range rules {
		if !slices.Contains([]string{"block", "direct", "proxy"}, r.Outbound) || len(r.IP)+len(r.Domain) == 0 {
			return fmt.Errorf("rules need a domain or IP and a block, direct or proxy outbound")
		}
		for _, list := range [][]string{r.Domain, r.IP} {
			for _, s := range list {
				if strings.TrimSpace(s) == "" {
					return fmt.Errorf("empty rule entry")
				}
			}
		}
	}
	return nil
}
func ParseSubProfiles(text string) ([]SubProfile, error) {
	if strings.TrimSpace(text) == "" {
		return nil, nil
	}
	var profiles []SubProfile
	if err := json.Unmarshal([]byte(text), &profiles); err != nil {
		return nil, err
	}
	if len(profiles) > 32 {
		return nil, fmt.Errorf("up to 32 subscription profiles")
	}
	seen := map[string]bool{}
	for _, p := range profiles {
		if strings.TrimSpace(p.Name) == "" || seen[p.Name] {
			return nil, fmt.Errorf("subscription profile names must be distinct and nonempty")
		}
		seen[p.Name] = true
		if !slices.Contains([]string{"", "random", "roundRobin", "leastLoad", "leastPing"}, p.Strategy) {
			return nil, fmt.Errorf("invalid strategy in %s", p.Name)
		}
		for _, cost := range p.Weights {
			if cost <= 0 {
				return nil, fmt.Errorf("invalid weight in %s", p.Name)
			}
		}
		for k := range p.DNS {
			if strings.EqualFold(k, "script") {
				return nil, fmt.Errorf("subscription DNS cannot reference a local script")
			}
		}
		if p.Source != "" {
			u, err := url.Parse(p.Source)
			if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil {
				return nil, fmt.Errorf("rule source must use HTTPS without user information")
			}
		}
		if err := ValidateSubRules(p.Rules); err != nil {
			return nil, err
		}
	}
	return profiles, nil
}
