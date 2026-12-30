// Package mtproto translates Telegram inbounds to private Telemt configurations.
package mtproto

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"github.com/mhsanaei/3x-ui/v2/database/model"
	"maps"
	"slices"
	"strings"
	"unicode"
)

// Instance is what one Telemt process is to serve.
type Instance struct {
	Id            int
	Tag           string
	Listen        string
	Port          int
	Limits, IPs   map[string]int
	Secrets       map[string]string // client email -> secret
	Debug         bool
	ProxyProtocol bool
	PreferIP      string
	FrontingIP    string
	FrontingPort  int
	FrontingProxy bool
	// SocksPort, when set, is the loopback SOCKS server of the Xray core that Telemt
	// reaches Telegram through, so routing rules apply to it.
	SocksPort int
}

type settings struct {
	ProxyProtocolListener bool   `json:"proxyProtocolListener"`
	Debug                 bool   `json:"debug"`
	PreferIP              string `json:"preferIp"`
	DomainFronting        struct {
		IP            string `json:"ip"`
		Port          int    `json:"port"`
		ProxyProtocol bool   `json:"proxyProtocol"`
	} `json:"domainFronting"`
	RouteThroughXray bool `json:"routeThroughXray"`
	RouteXrayPort    int  `json:"routeXrayPort"`
	Clients          []struct {
		SessionLimit, LimitIP int
		ID                    string `json:"id"`
		Email                 string `json:"email"`
		Enable                bool   `json:"enable"`
	} `json:"clients"`
}

// ValidSecret reports whether s is a FakeTLS secret: "ee", 16 random bytes and
// the domain to look like, all in hex.
func ValidSecret(s string) bool {
	raw, err := hex.DecodeString(s)
	if err != nil || len(raw) <= 17 || len(raw) > 270 || raw[0] != 0xee {
		return false
	}
	for _, b := range raw[17:] {
		if !(b >= 'a' && b <= 'z' || b >= 'A' && b <= 'Z' || b >= '0' && b <= '9' || b == '-' || b == '.') {
			return false
		}
	}
	return true
}

// FromInbound derives the instance of an inbound, leaving out the clients for
// which served returns false. It is false when there is nobody to serve.
func FromInbound(inbound *model.Inbound, served func(email string) bool) (Instance, bool) {
	var s settings
	if inbound.Protocol != model.MTProto || json.Unmarshal([]byte(inbound.Settings), &s) != nil {
		return Instance{}, false
	}
	secrets := map[string]string{}
	for _, c := range s.Clients {
		// one bad entry would make Telemt refuse the whole file
		if c.Enable && c.Email != "" && !strings.ContainsFunc(c.Email, unicode.IsControl) &&
			ValidSecret(c.ID) && served(c.Email) {
			secrets[c.Email] = c.ID
		}
	}
	if len(secrets) == 0 {
		return Instance{}, false
	}
	inst := Instance{
		Id:            inbound.Id,
		Tag:           inbound.Tag,
		Listen:        inbound.Listen,
		Port:          inbound.Port,
		Secrets:       secrets,
		Debug:         s.Debug,
		ProxyProtocol: s.ProxyProtocolListener,
		PreferIP:      s.PreferIP,
		FrontingIP:    strings.TrimSpace(s.DomainFronting.IP),
		FrontingPort:  s.DomainFronting.Port,
		FrontingProxy: s.DomainFronting.ProxyProtocol,
	}
	inst.Limits = map[string]int{}
	inst.IPs = map[string]int{}
	for _, c := range s.Clients {
		if secrets[c.Email] != "" {
			inst.Limits[c.Email] = c.SessionLimit
			inst.IPs[c.Email] = c.LimitIP
		}
	}
	if s.RouteThroughXray {
		inst.SocksPort = s.RouteXrayPort
	}
	return inst, true
}

// Keep client identifiers out of metrics, logs and TOML keys.
func alias(email string) string { return fmt.Sprintf("u%x", sha256.Sum256([]byte(email)))[:25] }

func (inst Instance) emails() []string { return slices.Sorted(maps.Keys(inst.Secrets)) }

// domains lists the cover domains of the secrets, the first client's first.
func (inst Instance) domains() []string {
	domains := []string{}
	for _, email := range inst.emails() {
		d, _ := hex.DecodeString(inst.Secrets[email][34:])
		if !slices.Contains(domains, string(d)) {
			domains = append(domains, string(d))
		}
	}
	return domains
}

func (inst Instance) config(api int, token string, metrics int) string {
	var b strings.Builder
	listen := strings.Trim(inst.Listen, "[]")
	if listen == "" {
		listen = "0.0.0.0"
	}
	listeners := fmt.Sprintf("[[server.listeners]]\nip = %q\n", listen)
	if listen == "::" { // Telemt binds it for IPv6 alone
		listeners += "[[server.listeners]]\nip = \"0.0.0.0\"\n"
	}
	emails := inst.emails()
	domains := inst.domains()
	// links.show: by default Telemt prints every client's link, and its output is logged
	fmt.Fprintf(&b, `[general]
use_middle_proxy = false
[general.links]
show = []
[general.modes]
classic = false
secure = false
tls = true
[server]
port = %d
proxy_protocol = %t
metrics_listen = "127.0.0.1:%d"
metrics_whitelist = ["127.0.0.1/32"]
[server.api]
enabled = true
listen = "127.0.0.1:%d"
whitelist = ["127.0.0.1/32"]
auth_header = "Bearer %s"
%s[censorship]
tls_domain = %q
tls_domains = %s
tls_emulation = false
`, inst.Port, inst.ProxyProtocol, metrics, api, token, listeners, domains[0], jsonArray(domains))
	if inst.FrontingIP != "" {
		fmt.Fprintf(&b, "mask_host = %q\n", inst.FrontingIP)
	}
	if inst.FrontingPort > 0 {
		fmt.Fprintf(&b, "mask_port = %d\n", inst.FrontingPort)
	}
	if inst.FrontingProxy {
		b.WriteString("mask_proxy_protocol = 1\n")
	}
	b.WriteString("[access]\nuser_max_unique_ips_mode = \"active_window\"\n[access.users]\n")
	for _, email := range emails {
		fmt.Fprintf(&b, "%s = %q\n", alias(email), inst.Secrets[email][2:34])
	}
	for k, limits := range []map[string]int{inst.Limits, inst.IPs} {
		fmt.Fprintf(&b, "[access.%s]\n", []string{"user_max_tcp_conns", "user_max_unique_ips"}[k])
		for _, email := range emails {
			if n := limits[email]; n > 0 {
				fmt.Fprintf(&b, "%s = %d\n", alias(email), n)
			}
		}
	}
	if strings.Contains(listen, ":") {
		b.WriteString("[network]\nipv6 = true\n")
	}
	b.WriteString("[[upstreams]]\n")
	if inst.SocksPort > 0 {
		fmt.Fprintf(&b, "type = \"socks5\"\naddress = \"127.0.0.1:%d\"\n", inst.SocksPort)
	} else {
		b.WriteString("type = \"direct\"\n")
	}
	if strings.Contains(inst.PreferIP, "6") {
		b.WriteString("prefer = 6\n")
	} else if strings.Contains(inst.PreferIP, "4") {
		b.WriteString("prefer = 4\n")
	}
	// in [network] this would close the listener of the other family too
	if strings.HasPrefix(inst.PreferIP, "only-") {
		fmt.Fprintf(&b, "ipv4 = %t\nipv6 = %t\n", inst.PreferIP == "only-ipv4", inst.PreferIP == "only-ipv6")
	}
	return b.String()
}
func jsonArray(v []string) string { b, _ := json.Marshal(v); return string(b) }
