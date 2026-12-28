package sub

import (
	"regexp"
	"slices"
	"strings"

	yaml "github.com/goccy/go-yaml"

	"github.com/mhsanaei/3x-ui/v2/logger"
)

var clashRuleLine = regexp.MustCompile(`(?i)^[a-z][a-z0-9-]*,`)

// mergeClashRules adds the admin's text to a profile (from upstream v3.13.0). It is
// either rule lines, a YAML list of rules, or a YAML map: its rules go before
// MATCH,PROXY (or replace it when they end in their own MATCH), its proxy-groups
// join PROXY, and other keys (dns, sniffer, rule-providers, ...) are copied.
func mergeClashRules(config map[string]any, text string) {
	text = strings.TrimSpace(text)
	if text == "" {
		return
	}
	var custom any
	err := yaml.Unmarshal([]byte(text), &custom)
	switch value := custom.(type) {
	case []any:
		addClashRules(config, value)
		return
	case map[string]any:
		if err != nil {
			break
		}
		for key, item := range value {
			list, isList := item.([]any)
			switch key {
			case "proxies": // the servers are the subscription's own
			case "rules":
				addClashRules(config, list)
			case "proxy-groups":
				if isList {
					config[key] = mergeClashGroups(config[key].([]map[string]any), list)
				}
			default:
				config[key] = item
			}
		}
		return
	}
	var lines []any
	for line := range strings.Lines(text) {
		line, _, _ = strings.Cut(strings.TrimSpace(line), " #")
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		// broken YAML read as rules would make the client refuse the whole profile
		if !clashRuleLine.MatchString(line) {
			logger.Warning("sub: ignoring the Clash rules, neither rules nor valid YAML:", line)
			return
		}
		lines = append(lines, line)
	}
	addClashRules(config, lines)
}

func addClashRules(config map[string]any, custom []any) {
	if len(custom) == 0 {
		return
	}
	hasMatch := slices.ContainsFunc(custom, func(rule any) bool {
		text, _ := rule.(string)
		kind, _, _ := strings.Cut(text, ",")
		return strings.EqualFold(strings.TrimSpace(kind), "MATCH")
	})
	if !hasMatch {
		custom = append(custom, config["rules"].([]any)...)
	}
	config["rules"] = custom
}

// mergeClashGroups puts the admin's groups first; one named PROXY replaces ours.
func mergeClashGroups(own []map[string]any, custom []any) []any {
	names := map[any]bool{}
	for _, group := range custom {
		g, _ := group.(map[string]any)
		if name, ok := g["name"].(string); ok { // other types may not be hashable
			names[name] = true
		}
	}
	for _, group := range own {
		if !names[group["name"]] {
			custom = append(custom, group)
		}
	}
	return custom
}
