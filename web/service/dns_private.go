package service

import (
	"encoding/json"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"

	"github.com/mhsanaei/3x-ui/v2/xray"
)

// dnsOwnTag names the core's DNS queries when the template gives them no tag.
const dnsOwnTag = "dns-internal"

var sharedAddresses = netip.MustParsePrefix("100.64.0.0/10")

// privateDNSServer returns where the core sends the queries of one dns.servers entry, if
// that is a private address its routing decides about. The "+local" forms skip routing.
func privateDNSServer(entry any) (string, int, bool) {
	address, port := "", 53
	switch server := entry.(type) {
	case string:
		address = server
	case map[string]any:
		address, _ = server["address"].(string)
		if value, ok := server["port"].(float64); ok && value > 0 {
			port = int(value)
		}
	}
	host := address
	if scheme, _, found := strings.Cut(address, "://"); found {
		// the core takes the port of a URL from the URL alone
		port = 53
		switch strings.ToLower(scheme) {
		case "https", "h2c":
			port = 443
		case "tcp", "udp":
		default:
			return "", 0, false
		}
		parsed, err := url.Parse(address)
		if err != nil {
			return "", 0, false
		}
		host = parsed.Hostname()
		if value, err := strconv.Atoi(parsed.Port()); err == nil {
			port = value
		}
	}
	ip, err := netip.ParseAddr(host)
	if err != nil || !(ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast() || sharedAddresses.Contains(ip)) {
		return "", 0, false
	}
	return ip.String(), port, true
}

// allowPrivateDNS lets the core reach its own DNS servers on private addresses past the
// rule that blocks geoip:private. The added rules match only the tag of the core's DNS
// queries, so proxy users stay blocked. The stored template is not touched.
func allowPrivateDNS(config *xray.Config) {
	var dns, routing map[string]any
	var outbounds []struct{ Tag, Protocol string }
	if json.Unmarshal(config.DNSConfig, &dns) != nil || json.Unmarshal(config.RouterConfig, &routing) != nil ||
		json.Unmarshal(config.OutboundConfigs, &outbounds) != nil {
		return
	}
	direct, blocked := "", map[string]bool{}
	for _, outbound := range outbounds {
		switch outbound.Protocol {
		case "freedom":
			if direct == "" || outbound.Tag == "direct" {
				direct = outbound.Tag
			}
		case "blackhole":
			blocked[outbound.Tag] = true
		}
	}
	rules, _ := routing["rules"].([]any)
	at := slices.IndexFunc(rules, func(r any) bool {
		rule, _ := r.(map[string]any)
		tag, _ := rule["outboundTag"].(string)
		ips, _ := rule["ip"].([]any)
		return blocked[tag] && slices.Contains(ips, any("geoip:private"))
	})
	if direct == "" || at < 0 {
		return
	}

	defaultTag, _ := dns["tag"].(string)
	untagged := false
	var allow []any
	servers, _ := dns["servers"].([]any)
	for _, entry := range servers {
		ip, port, ok := privateDNSServer(entry)
		if !ok {
			continue
		}
		server, _ := entry.(map[string]any)
		tag, _ := server["tag"].(string)
		if tag == "" {
			tag = defaultTag
		}
		if tag == "" {
			tag, untagged = dnsOwnTag, true
		}
		allow = append(allow, map[string]any{
			"type": "field", "inboundTag": []any{tag}, "ip": []any{ip}, "port": strconv.Itoa(port), "outboundTag": direct,
		})
	}
	if len(allow) == 0 {
		return
	}
	routing["rules"] = slices.Insert(rules, at, allow...)
	raw, err := json.Marshal(routing)
	if err != nil {
		return
	}
	if untagged {
		dns["tag"] = dnsOwnTag
		rawDNS, err := json.Marshal(dns)
		if err != nil {
			return
		}
		config.DNSConfig = rawDNS
	}
	config.RouterConfig = raw
}
