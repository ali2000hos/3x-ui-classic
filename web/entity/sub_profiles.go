package entity

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net"
	"net/url"
	"slices"
	"strconv"
	"strings"
)

// Only typed client preferences are permitted. Credentials and remote endpoints come from the authorized subscription.
type ClientTemplate struct {
	MixedPort     int    `json:"mixedPort,omitempty"`
	LogLevel      string `json:"logLevel,omitempty"`
	HTTPPort      int    `json:"httpPort,omitempty"`
	SOCKSPort     int    `json:"socksPort,omitempty"`
	Sniffing      string `json:"sniffing,omitempty"`
	ConnIdle      int    `json:"connIdle,omitempty"`
	KeepAlive     int    `json:"keepAlive,omitempty"`
	TCPConcurrent *bool  `json:"tcpConcurrent,omitempty"`
	UnifiedDelay  *bool  `json:"unifiedDelay,omitempty"`
}

func (t *ClientTemplate) UnmarshalJSON(data []byte) error {
	type plain ClientTemplate
	d := json.NewDecoder(bytes.NewReader(data))
	d.DisallowUnknownFields()
	if err := d.Decode((*plain)(t)); err != nil {
		return fmt.Errorf("unknown or invalid client template option")
	}
	return nil
}

// Profiles match exact inbound remarks. They only affect existing subscription members.
type SubProfile struct {
	Template      *ClientTemplate    `json:"template,omitempty"`
	ECH           string             `json:"ech,omitempty"`
	WarpEndpoints []string           `json:"warpEndpoints,omitempty"`
	PrivateDoH    bool               `json:"privateDoH,omitempty"`
	Test          *SubProbe          `json:"test,omitempty"`
	WarpTest      *SubProbe          `json:"warpTest,omitempty"`
	GeoSource     string             `json:"geoSource,omitempty"`
	ExplicitOnly  bool               `json:"explicitOnly,omitempty"`
	LocalDNS      string             `json:"localDNS,omitempty"`
	RemoteDNS     string             `json:"remoteDNS,omitempty"`
	FakeDNS       bool               `json:"fakeDNS,omitempty"`
	Filters       []string           `json:"filters,omitempty"`
	Chain         string             `json:"chain,omitempty"`
	Fragment      *SubFragment       `json:"fragment,omitempty"`
	Warp          string             `json:"warp,omitempty"`
	Name          string             `json:"name"`
	Inbounds      []string           `json:"inbounds"`
	Strategy      string             `json:"strategy"`
	Weights       map[string]float64 `json:"weights"`
	DNS           map[string]any     `json:"dns"`
	Rules         []SubRule          `json:"rules"`
	Source        string             `json:"source"`
}

type SubProbe struct {
	URL      string `json:"url,omitempty"`
	Interval int    `json:"interval,omitempty"` // seconds
	Timeout  int    `json:"timeout,omitempty"`  // seconds
}

func (p SubProfile) validateClientPolicy() error {
	if t := p.Template; t != nil {
		seen := map[int]bool{}
		for _, port := range []int{t.MixedPort, t.HTTPPort, t.SOCKSPort} {
			if port == 0 {
				continue
			}
			if port < 1024 || port > 65535 || seen[port] {
				return fmt.Errorf("client template needs distinct ports from 1024 to 65535")
			}
			seen[port] = true
		}
		if !slices.Contains([]string{"", "info", "warn", "error"}, t.LogLevel) || !slices.Contains([]string{"", "on", "off"}, t.Sniffing) {
			return fmt.Errorf("invalid client template log level or sniffing option")
		}
		if t.ConnIdle != 0 && (t.ConnIdle < 10 || t.ConnIdle > 86400) || t.KeepAlive != 0 && (t.KeepAlive < 5 || t.KeepAlive > 3600) {
			return fmt.Errorf("client template idle timeout must be 10–86400 seconds and keepalive 5–3600 seconds")
		}
	}
	if !slices.Contains([]string{"", "off", "require"}, p.ECH) || p.ECH == "require" && p.Warp != "" {
		return fmt.Errorf("invalid ECH mode for profile")
	}
	if p.PrivateDoH && (!strings.HasPrefix(p.RemoteDNS, "https://") || p.LocalDNS == "") {
		return fmt.Errorf("private DoH requires HTTPS remoteDNS and a localDNS bootstrap IP")
	}
	if p.GeoSource != "" && p.GeoSource != "metacubex" {
		return fmt.Errorf("unknown Geo source")
	}
	for _, probe := range []*SubProbe{p.Test, p.WarpTest} {
		if probe == nil {
			continue
		}
		if probe.Interval != 0 && (probe.Interval < 10 || probe.Interval > 86400) || probe.Timeout < 0 || probe.Timeout > 60 {
			return fmt.Errorf("test interval must be 10–86400 seconds and timeout 1–60 seconds or zero for defaults")
		}
		if raw := probe.URL; raw != "" && (len(raw) > 2048 || !strings.HasPrefix(raw, "https://") || strings.ContainsAny(raw, "?#\\ \t\r\n") || !validResolverURL(raw, false, false)) {
			return fmt.Errorf("test URL requires HTTPS without credentials, fragment or query")
		}
	}
	if len(p.WarpEndpoints) > 16 || len(p.WarpEndpoints) > 0 && p.Warp == "" {
		return fmt.Errorf("up to 16 endpoints per WARP profile")
	}
	seen := map[string]bool{}
	for _, endpoint := range p.WarpEndpoints {
		host, port, err := net.SplitHostPort(endpoint)
		n, e := strconv.ParseUint(port, 10, 16)
		if err != nil || e != nil || n == 0 || strconv.Itoa(int(n)) != port || net.JoinHostPort(host, port) != endpoint {
			return fmt.Errorf("WARP endpoints require host:port")
		}
		if ip := net.ParseIP(host); ip != nil {
			if !ip.IsGlobalUnicast() || ip.IsPrivate() {
				return fmt.Errorf("WARP endpoint requires public IP")
			}
			host = ip.String()
		} else {
			host = strings.ToLower(strings.TrimSuffix(host, "."))
			if !ValidDNSName(host) || !strings.Contains(host, ".") || strings.HasSuffix(host, ".localhost") || strings.Trim(host, ".0123456789") == "" {
				return fmt.Errorf("invalid WARP hostname")
			}
		}
		key := net.JoinHostPort(host, port)
		if seen[key] {
			return fmt.Errorf("duplicate WARP endpoint")
		}
		seen[key] = true
	}
	return nil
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
		if err := p.validateTransport(); err != nil {
			return nil, err
		}
		if err := p.validateClientPolicy(); err != nil {
			return nil, err
		}
		if !slices.Contains([]string{"", "random", "roundRobin", "leastLoad", "leastPing"}, p.Strategy) {
			return nil, fmt.Errorf("invalid strategy in %s", p.Name)
		}
		for _, cost := range p.Weights {
			if cost <= 0 {
				return nil, fmt.Errorf("invalid weight in %s", p.Name)
			}
		}
		if p.LocalDNS != "" && net.ParseIP(p.LocalDNS) == nil {
			return nil, fmt.Errorf("localDNS requires a resolver IP")
		}
		if p.RemoteDNS != "" && net.ParseIP(p.RemoteDNS) == nil {
			if !strings.HasPrefix(p.RemoteDNS, "https://") || strings.ContainsAny(p.RemoteDNS, "?# \t\r\n") || !validResolverURL(p.RemoteDNS, false, true) {
				return nil, fmt.Errorf("remoteDNS requires an IP or an HTTPS DoH endpoint without credentials or query")
			}
			u, _ := url.Parse(p.RemoteDNS)
			if net.ParseIP(u.Hostname()) == nil && p.LocalDNS == "" {
				return nil, fmt.Errorf("DoH hostname requires a localDNS bootstrap IP")
			}
		}
		if p.FakeDNS && p.RemoteDNS == "" && p.LocalDNS == "" {
			return nil, fmt.Errorf("fakeDNS requires a DNS resolver")
		}
		if len(p.DNS) > 0 && (p.LocalDNS != "" || p.RemoteDNS != "") {
			return nil, fmt.Errorf("choose either native Xray dns or shared DNS settings")
		}
		for _, filter := range p.Filters {
			if !slices.Contains([]string{"ads", "malware", "phishing", "mining", "adult", "udp443"}, filter) {
				return nil, fmt.Errorf("unknown security filter")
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

func ValidDNSName(s string) bool {
	if len(s) > 253 || s == "" {
		return false
	}
	for _, l := range strings.Split(strings.TrimSuffix(s, "."), ".") {
		if len(l) == 0 || len(l) > 63 || l[0] == '-' || l[len(l)-1] == '-' {
			return false
		}
		for _, c := range l {
			if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-') {
				return false
			}
		}
	}
	return true
}
func ValidResolver(raw string, udp bool) bool {
	return validResolverURL(raw, udp, false)
}

func validResolverURL(raw string, udp, requirePath bool) bool {
	u, e := url.Parse(raw)
	if e != nil || u.User != nil || u.Fragment != "" || strings.HasSuffix(u.Host, ":") || (!ValidDNSName(u.Hostname()) && net.ParseIP(u.Hostname()) == nil) {
		return false
	}
	if u.Port() != "" {
		p, err := strconv.ParseUint(u.Port(), 10, 16)
		if err != nil || p == 0 {
			return false
		}
	}
	if _, e = url.ParseQuery(u.RawQuery); e != nil {
		return false
	}
	if udp && u.Scheme == "udp" {
		return u.Path == "" && u.RawQuery == ""
	}
	return (u.Scheme == "https" || !udp && u.Scheme == "https+local" || udp && u.Scheme == "h2c") && (!requirePath || u.Path != "" && u.Path != "/")
}
