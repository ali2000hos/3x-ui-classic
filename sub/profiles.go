package sub

import (
	"encoding/json"
	"github.com/mhsanaei/3x-ui/v2/util/json_util"
	"github.com/mhsanaei/3x-ui/v2/web/entity"
	"maps"
	"net"
	"net/url"
	"slices"
)

type subProfile struct {
	entity.SubProfile
	native bool
	remote *remoteRouting
	report func(string, int, string)
}

func (p subProfile) probe() *entity.SubProbe {
	if p.Warp != "" && p.WarpTest != nil {
		return p.WarpTest
	}
	return p.Test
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

// Only requests that select a profile can introduce new client policies.
func (p subProfile) explicitOnly() bool {
	return p.Template != nil || p.ExplicitOnly || p.ECH != "" || p.Test != nil || p.WarpTest != nil || p.GeoSource != "" || p.LocalDNS != "" || p.RemoteDNS != "" || len(p.Filters) > 0 || p.Chain != "" || p.Fragment != nil || p.Warp != ""
}
func (p subProfile) matches(remark string) bool {
	return len(p.Inbounds) == 0 || slices.Contains(p.Inbounds, remark)
}
func (p subProfile) apply(s *SubJsonService) *SubJsonService {
	local := *s
	local.configJson = maps.Clone(s.configJson)
	if t := p.Template; t != nil {
		if t.LogLevel != "" {
			log := t.LogLevel
			if log == "warn" {
				log = "warning"
			}
			local.configJson["log"] = map[string]any{"loglevel": log}
		}
		if t.ConnIdle > 0 {
			// Copy only the edited branch of the embedded Xray defaults.
			policy := maps.Clone(local.configJson["policy"].(map[string]any))
			levels := maps.Clone(policy["levels"].(map[string]any))
			level := maps.Clone(levels["8"].(map[string]any))
			level["connIdle"] = t.ConnIdle
			levels["8"], policy["levels"], local.configJson["policy"] = level, levels, policy
		}
		if t.MixedPort != 0 || t.HTTPPort != 0 || t.SOCKSPort != 0 || t.Sniffing != "" {
			defaults, _ := local.configJson["inbounds"].([]any)
			ins := slices.Clone(defaults)
			if t.SOCKSPort != 0 {
				ins = append(ins, map[string]any{"protocol": "socks", "tag": "socks", "port": t.SOCKSPort, "settings": map[string]any{"auth": "noauth", "udp": true, "userLevel": 8}})
			}
			for i, raw := range ins {
				in, ok := raw.(map[string]any)
				if !ok {
					continue
				}
				in = maps.Clone(in)
				in["listen"] = "127.0.0.1"
				if in["protocol"] == "mixed" && t.MixedPort != 0 {
					in["port"] = t.MixedPort
				} else if in["protocol"] == "http" && t.HTTPPort != 0 {
					in["port"] = t.HTTPPort
				}
				if t.Sniffing != "" {
					in["sniffing"] = map[string]any{"enabled": t.Sniffing == "on", "destOverride": []string{"http", "tls", "quic", "fakedns"}}
				}
				ins[i] = in
			}
			local.configJson["inbounds"] = ins
		}
	}
	if len(p.DNS) > 0 {
		local.configJson["dns"] = p.DNS
	}
	rules := p.clientRules()
	if p.LocalDNS != "" || p.RemoteDNS != "" {
		var servers []any
		if p.LocalDNS != "" {
			local := map[string]any{"address": p.LocalDNS, "tag": "dns-local"}
			if p.RemoteDNS != "" {
				var domains []string
				for _, r := range rules {
					if r.Outbound == "direct" {
						domains = append(domains, r.Domain...)
					}
				}
				if u, err := url.Parse(p.RemoteDNS); err == nil && u.Hostname() != "" && net.ParseIP(u.Hostname()) == nil {
					domains = append(domains, "full:"+u.Hostname())
				}
				if len(domains) > 0 {
					local["domains"] = domains
				}
				local["skipFallback"] = true
			}
			servers = append(servers, local)
		}
		if p.FakeDNS {
			servers = append(servers, "fakedns")
		}
		if p.RemoteDNS != "" {
			servers = append(servers, p.RemoteDNS)
		}
		local.configJson["dns"] = map[string]any{"servers": servers, "disableFallbackIfMatch": true}
	}
	blockQUIC := slices.Contains(p.Filters, "udp443")
	if blockQUIC || len(rules) > 0 || p.LocalDNS != "" {
		base, _ := s.configJson["routing"].(map[string]any)
		routing := maps.Clone(base)
		if routing == nil {
			routing = map[string]any{}
		}
		defaults, _ := routing["rules"].([]any)
		merged := make([]any, 0, len(rules)+len(defaults))
		if blockQUIC {
			merged = append(merged, map[string]any{"type": "field", "network": "udp", "port": "443", "outboundTag": "block"})
		}
		if p.LocalDNS != "" {
			merged = append(merged, map[string]any{"type": "field", "inboundTag": []string{"dns-local"}, "outboundTag": "direct"})
		}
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
		if profile.Strategy == "" || profile.explicitOnly() {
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

// Keep domain and CIDR blocks separate. Xray requires all fields of a rule to match.
func (p subProfile) clientRules() []entity.SubRule {
	var rules []entity.SubRule
	for _, f := range []string{"ads", "malware", "phishing", "mining", "adult"} {
		if !slices.Contains(p.Filters, f) {
			continue
		}
		key := f
		switch f {
		case "ads":
			key = "category-ads-all"
		case "adult":
			key = "category-porn"
		case "mining":
			key = "cryptominers"
		}
		rules = append(rules, entity.SubRule{Outbound: "block", Domain: []string{"geosite:" + key}})
		if f == "malware" || f == "phishing" {
			rules = append(rules, entity.SubRule{Outbound: "block", IP: []string{"geoip:" + key}})
		}
	}
	rules = append(rules, p.Rules...)
	if p.remote != nil {
		var extra []entity.SubRule
		if json.Unmarshal([]byte(p.remote.get()), &extra) == nil {
			rules = append(rules, extra...)
		}
	}
	return rules
}
