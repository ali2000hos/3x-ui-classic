package sub

import (
	"errors"
	"net"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode"

	"github.com/mhsanaei/3x-ui/v2/web/entity"
)

var geoLabel = regexp.MustCompile("^[a-z0-9][a-z0-9_-]{0,62}$")

// Remote rules may use all of Xray's syntax except files; portableRules narrows it for the other cores.
func validateRemoteRules(rules []entity.SubRule) error {
	for _, r := range rules {
		for i, raw := range slices.Concat(r.Domain, r.IP) {
			isIP := i >= len(r.Domain)
			if isIP {
				raw = strings.TrimLeft(raw, "!")
			}
			kind, v, found := strings.Cut(raw, ":")
			switch {
			case strings.IndexFunc(raw, unicode.IsControl) >= 0:
				return errors.New("control character in a rule")
			case found && (kind == "ext" || strings.HasPrefix(kind, "ext-")):
				return errors.New("file reference in a rule")
			case found && (kind == "geosite" || kind == "geoip"):
				if strings.ContainsAny(v, "/\\,") {
					return errors.New("invalid geo label")
				}
			case isIP:
				if _, err := netip.ParsePrefix(raw); err != nil && net.ParseIP(raw) == nil {
					return errors.New("invalid IP rule")
				}
			case found && kind == "regexp":
				if _, err := regexp.Compile(v); err != nil {
					return errors.New("invalid domain expression")
				}
			case strings.Contains(raw, ","):
				return errors.New("unsafe domain rule")
			}
		}
	}
	return nil
}

// Only translate rules with matching semantics. In particular, a mixed Xray
// rule is AND, while two separate rules would change that into OR.
func (p subProfile) portableRules(add func(action, kind, value string)) error {
	if len(p.DNS) > 0 {
		return errors.New("native Xray DNS requires Xray")
	}
	for _, r := range p.clientRules() {
		if len(r.IP) > 0 && len(r.Domain) > 0 {
			return errors.New("combined IP and domain rules require Xray")
		}
		for _, raw := range r.Domain {
			kind, v, found := strings.Cut(raw, ":")
			if !found {
				kind, v = "keyword", raw
			}
			if kind == "geosite" {
				if !geoLabel.MatchString(v) {
					return errors.New("invalid geosite label")
				}
			} else if kind == "regexp" {
				if v == "" || strings.ContainsAny(v, ",\x00\r\n") {
					return errors.New("unsafe domain expression")
				}
				if _, err := regexp.Compile(v); err != nil {
					return errors.New("invalid domain expression")
				}
			} else if (kind != "keyword" && kind != "full" && kind != "domain") || !entity.ValidDNSName(v) {
				return errors.New("unsupported domain rule")
			}
			add(r.Outbound, kind, v)
		}
		for _, raw := range r.IP {
			if v, ok := strings.CutPrefix(raw, "geoip:"); ok {
				if !geoLabel.MatchString(v) {
					return errors.New("invalid geoip label")
				}
				add(r.Outbound, "geoip", v)
				continue
			}
			prefix, err := netip.ParsePrefix(raw)
			if err != nil {
				addr, e := netip.ParseAddr(raw)
				if e != nil || addr.Zone() != "" {
					return errors.New("invalid IP rule")
				}
				prefix = netip.PrefixFrom(addr, addr.BitLen())
			}
			kind := "ip"
			if prefix.Addr().Is6() {
				kind = "ip6"
			}
			add(r.Outbound, kind, prefix.Masked().String())
		}
	}
	return nil
}

// The Iran and security lists have no matching MetaCubeX sets.
func (p subProfile) metaGeo(kind, v string) bool {
	return p.GeoSource == "metacubex" && v != "malware" && v != "phishing" && !(kind == "geosite" && (v == "ir" || v == "category-ir" || v == "cryptominers"))
}

const metaGeoBase = "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/"

func applySingPolicy(cfg map[string]any, p *subProfile) error {
	if p == nil {
		return nil
	}
	route := cfg["route"].(map[string]any)
	var rules, sets, dnsRules []any
	if p.Template != nil && p.Template.Sniffing == "on" {
		rules = append(rules, map[string]any{"action": "sniff", "sniffer": []string{"http", "tls", "quic"}})
	}
	if slices.Contains(p.Filters, "udp443") {
		rules = append(rules, map[string]any{"network": "udp", "port": 443, "action": "reject"})
	}
	seen := map[string]bool{}
	fields := map[string]string{"regexp": "domain_regex", "full": "domain", "domain": "domain_suffix", "keyword": "domain_keyword", "ip": "ip_cidr", "ip6": "ip_cidr"}
	err := p.portableRules(func(action, kind, v string) {
		field := fields[kind]
		if kind == "geoip" || kind == "geosite" {
			field = "rule_set"
			label := v
			v = kind + "-" + v
			if !seen[v] {
				seen[v] = true
				source := "https://raw.githubusercontent.com/Chocolate4U/Iran-sing-box-rules/rule-set/" + v + ".srs"
				if p.metaGeo(kind, label) {
					source = metaGeoBase + "sing/geo/" + kind + "/" + label + ".srs"
				}
				sets = append(sets, map[string]any{"tag": v, "type": "remote", "format": "binary", "url": source})
			}
		}
		rule := map[string]any{field: []string{v}}
		if action == "block" {
			rule["action"] = "reject"
		} else {
			rule["action"] = "route"
			rule["outbound"] = action
		}
		rules = append(rules, rule)
		if action == "direct" && p.LocalDNS != "" && kind != "ip" && kind != "ip6" && kind != "geoip" {
			dnsRules = append(dnsRules, map[string]any{field: []string{v}, "action": "route", "server": "local"})
		}
	})
	if err != nil {
		return err
	}
	if len(rules) > 0 {
		route["rules"] = rules
	}
	if len(sets) > 0 {
		route["rule_set"] = sets
	}
	if p.RemoteDNS == "" && p.LocalDNS == "" {
		return nil
	}
	var servers []any
	final := "local"
	if p.LocalDNS != "" {
		servers = append(servers, map[string]any{"tag": "local", "type": "udp", "server": p.LocalDNS})
	} else {
		servers = append(servers, map[string]any{"tag": "local", "type": "local"})
	}
	if p.RemoteDNS != "" {
		final = "remote"
		server := map[string]any{"tag": "remote", "type": "udp", "server": p.RemoteDNS, "detour": "proxy"}
		if strings.HasPrefix(p.RemoteDNS, "https://") {
			u, _ := url.Parse(p.RemoteDNS)
			server["type"], server["server"], server["path"] = "https", u.Hostname(), u.Path
			if u.Port() != "" {
				server["server_port"], _ = strconv.Atoi(u.Port())
			}
			if net.ParseIP(u.Hostname()) == nil {
				server["domain_resolver"] = "local"
			}
		}
		servers = append(servers, server)
	}
	if p.FakeDNS {
		servers = append(servers, map[string]any{"tag": "fake", "type": "fakeip", "inet4_range": "198.18.0.0/15", "inet6_range": "fc00::/18"})
		dnsRules = append(dnsRules, map[string]any{"query_type": []string{"A", "AAAA"}, "action": "route", "server": "fake"})
	}
	cfg["dns"] = map[string]any{"servers": servers, "final": final, "rules": dnsRules}
	route["default_domain_resolver"] = "local"
	return nil
}

func applyMihomoPolicy(cfg map[string]any, p *subProfile) error {
	if p.Chain != "" || p.Warp == "wow" {
		if _, ok := cfg["proxy-groups"].([]map[string]any); !ok {
			return errors.New("custom groups conflict with chain")
		}
	}
	if p.Strategy != "" {
		groups, ok := cfg["proxy-groups"].([]map[string]any)
		if !ok {
			return errors.New("custom proxy-groups conflict with automatic selection")
		}
		group := groups[0]
		nodes := group["proxies"].([]string)
		if len(nodes) > 0 && nodes[len(nodes)-1] == "DIRECT" {
			nodes = nodes[:len(nodes)-1]
		}
		if len(nodes) > 1 {
			auto := map[string]any{"name": "AUTO", "type": "url-test", "url": "https://www.google.com/generate_204", "interval": 300, "proxies": nodes}
			if q := p.probe(); q != nil {
				if q.URL != "" {
					auto["url"] = q.URL
				}
				if q.Interval > 0 {
					auto["interval"] = q.Interval
				}
				if q.Timeout > 0 {
					auto["timeout"] = q.Timeout * 1000
				}
			}
			if p.Strategy == "roundRobin" {
				auto["type"] = "load-balance"
				auto["strategy"] = "round-robin"
			}
			group["proxies"] = append([]string{"AUTO"}, group["proxies"].([]string)...)
			cfg["proxy-groups"] = []map[string]any{group, auto}
		}
	}
	targets := map[string]string{"proxy": "PROXY", "direct": "DIRECT", "block": "REJECT"}
	fields := map[string]string{"regexp": "DOMAIN-REGEX", "ip": "IP-CIDR", "ip6": "IP-CIDR6", "geoip": "GEOIP", "geosite": "GEOSITE", "full": "DOMAIN", "keyword": "DOMAIN-KEYWORD", "domain": "DOMAIN-SUFFIX"}
	var rules []any
	if slices.Contains(p.Filters, "udp443") {
		rules = append(rules, "AND,((NETWORK,UDP),(DST-PORT,443)),REJECT")
	}
	providers := map[string]any{}
	local := map[string]string{}
	err := p.portableRules(func(action, kind, v string) {
		key := fields[kind] + "," + v
		switch kind {
		case "geosite", "geoip":
			if p.metaGeo(kind, v) || kind == "geosite" && v == "category-porn" {
				file := kind + "-" + v
				behavior := "domain"
				if kind == "geoip" {
					behavior = "ipcidr"
				}
				providers[file] = map[string]any{"type": "http", "behavior": behavior, "format": "mrs", "url": metaGeoBase + "meta/geo/" + kind + "/" + v + ".mrs", "interval": 86400}
				key = "RULE-SET," + file
			} else if v == "malware" || v == "phishing" || (kind == "geosite" && (v == "ir" || v == "category-ir" || v == "category-ads-all" || v == "cryptominers")) {
				file := v
				if file == "category-ir" {
					file = "ir"
				}
				behavior := "domain"
				if kind == "geoip" {
					file += "-ip"
					behavior = "ipcidr"
				}
				providers[file] = map[string]any{"type": "http", "behavior": behavior, "format": "text", "url": "https://raw.githubusercontent.com/Chocolate4U/Iran-clash-rules/release/" + file + ".txt", "interval": 86400}
				key = "RULE-SET," + file
			}
		}
		if action == "direct" && p.LocalDNS != "" {
			switch kind {
			case "domain":
				local["+."+v] = p.LocalDNS
			case "full":
				local[v] = p.LocalDNS
			case "geosite":
				if file, ok := strings.CutPrefix(key, "RULE-SET,"); ok {
					local["rule-set:"+file] = p.LocalDNS
				} else {
					local["geosite:"+v] = p.LocalDNS
				}
			}
		}
		rules = append(rules, key+","+targets[action])
	})
	if err != nil {
		return err
	}
	if len(providers) > 0 {
		if current, ok := cfg["rule-providers"].(map[string]any); ok {
			for key, item := range current {
				if _, exists := providers[key]; exists {
					return errors.New("conflicting rule provider")
				}
				providers[key] = item
			}
		}
		cfg["rule-providers"] = providers
	}
	addClashRules(cfg, rules)
	if p.RemoteDNS != "" || p.LocalDNS != "" {
		resolver := p.RemoteDNS
		if resolver == "" {
			resolver = p.LocalDNS
		}
		dns := map[string]any{"enable": true, "nameserver": []string{resolver}, "enhanced-mode": "redir-host"}
		if p.LocalDNS != "" {
			dns["default-nameserver"] = []string{p.LocalDNS}
			dns["proxy-server-nameserver"] = []string{p.LocalDNS}
		}
		if p.FakeDNS {
			dns["enhanced-mode"] = "fake-ip"
			dns["fake-ip-range"] = "198.18.0.1/16"
		}
		if len(local) > 0 {
			dns["nameserver-policy"] = local
		}
		cfg["dns"] = dns
	}
	return nil
}
