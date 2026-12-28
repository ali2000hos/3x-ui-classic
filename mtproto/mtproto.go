// Package mtproto serves Telegram MTProto (FakeTLS) inbounds. Xray has no such
// protocol, so each inbound runs as its own mtg-multi process, one secret per
// client. A client's secret is stored as its "id".
package mtproto

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"net/netip"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"unicode"

	"github.com/mhsanaei/3x-ui/v2/database/model"
	"github.com/mhsanaei/3x-ui/v2/sidecar"
)

// The pinned mtg-multi release (github.com/MHSanaei/mtg-multi), with the SHA-256
// of each archive as published in the release's checksum file.
const version = "1.17.0"

var checksums = map[string]string{
	"linux-386":   "f66204a2cdc6cbe33b134efe64af018586f43053b6d440187ef99c5a86ca60b9",
	"linux-amd64": "583eeb93790e60c6b8472aabce7256a2f24d944e7a774bb023eab123bb4b8c1d",
	"linux-arm64": "1f5d62e78a421dd38339e985667500144b056dd938c3101409d05db5ab4f42e3",
	// the ARMv5 build runs on every 32-bit ARM
	"linux-armv5": "7efb0b8be0460afadc50df5768b6be35e78f69c987e48bf523e5544aa90f041e",
	"linux-s390x": "1fb556e97b8f48a6060342e98feb94fc28af8a54a01b8cad088cd27315f0a48b",
}

// ReleaseFor is the archive for this platform; false means there is none.
func ReleaseFor(goos, goarch string) (sidecar.Release, bool) {
	if goarch == "arm" {
		goarch = "armv5"
	}
	platform := goos + "-" + goarch
	sum, ok := checksums[platform]
	if !ok {
		return sidecar.Release{}, false
	}
	name := "mtg-multi-" + version + "-" + platform
	return sidecar.Release{
		URL:    "https://github.com/MHSanaei/mtg-multi/releases/download/v" + version + "/" + name + ".tar.gz",
		SHA256: sum,
		Member: "mtg-multi",
	}, true
}

// BinaryName carries the version, so a newer pin is downloaded beside the old one.
func BinaryName() string {
	return "mtg-multi-" + version + "-" + runtime.GOOS + "-" + runtime.GOARCH
}

// Instance is what one mtg process is to serve.
type Instance struct {
	Id            int
	Tag           string
	Listen        string
	Port          int
	Secrets       map[string]string // client email -> secret
	Debug         bool
	ProxyProtocol bool
	PreferIP      string
	FrontingIP    string
	FrontingPort  int
	FrontingProxy bool
	// SocksPort, when set, is the loopback SOCKS server of the Xray core that mtg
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
		ID     string `json:"id"`
		Email  string `json:"email"`
		Enable bool   `json:"enable"`
	} `json:"clients"`
}

// ValidSecret reports whether s is a FakeTLS secret: "ee", 16 random bytes and
// the domain to look like, all in hex.
func ValidSecret(s string) bool {
	raw, err := hex.DecodeString(s)
	return err == nil && len(raw) > 17 && raw[0] == 0xee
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
		// one bad entry would make mtg refuse the whole file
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
	if s.RouteThroughXray {
		inst.SocksPort = s.RouteXrayPort
	}
	return inst, true
}

// config is the instance as mtg-multi's TOML. [secrets] has to come last.
func (inst Instance) config(apiPort int, apiToken string) string {
	var b strings.Builder
	listen := inst.Listen
	if listen == "" {
		listen = "0.0.0.0"
	}
	fmt.Fprintf(&b, "bind-to = %q\n", net.JoinHostPort(listen, strconv.Itoa(inst.Port)))
	if inst.Debug {
		b.WriteString("debug = true\n")
	}
	if inst.ProxyProtocol {
		b.WriteString("proxy-protocol-listener = true\n")
	}
	if inst.PreferIP != "" {
		fmt.Fprintf(&b, "prefer-ip = %q\n", inst.PreferIP)
	}
	fmt.Fprintf(&b, "api-bind-to = \"127.0.0.1:%d\"\napi-token = %q\n", apiPort, apiToken)

	// Fronting to anything but the operator's own network answers by the stranger's
	// SNI, which on a CDN makes the inbound an open relay.
	addr, err := netip.ParseAddr(inst.FrontingIP)
	own := err == nil && (addr.IsLoopback() || addr.IsPrivate() || addr.IsLinkLocalUnicast())
	b.WriteString("\n[domain-fronting]\n")
	if inst.FrontingIP != "" {
		fmt.Fprintf(&b, "host = %q\n", inst.FrontingIP)
	}
	if inst.FrontingPort > 0 {
		fmt.Fprintf(&b, "port = %d\n", inst.FrontingPort)
	}
	if inst.FrontingProxy {
		b.WriteString("proxy-protocol = true\n")
	}
	if !own {
		b.WriteString("require-sni-match = true\n")
	}
	if inst.SocksPort > 0 {
		fmt.Fprintf(&b, "\n[network]\nproxies = [\"socks5://127.0.0.1:%d\"]\n", inst.SocksPort)
	}
	b.WriteString("\n[secrets]\n")
	emails := make([]string, 0, len(inst.Secrets))
	for email := range inst.Secrets {
		emails = append(emails, email)
	}
	slices.Sort(emails)
	for _, email := range emails {
		fmt.Fprintf(&b, "%q = %q\n", email, inst.Secrets[email])
	}
	return b.String()
}
