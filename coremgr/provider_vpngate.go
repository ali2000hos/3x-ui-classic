package coremgr

import (
	"cmp"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"maps"
	"net"
	"net/http"
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"time"

	"golang.org/x/net/proxy"
)

// VPN Gate is the public relay project of the University of Tsukuba. Nobody signs
// in: every relay takes the same client certificate, which the public list carries.
const vpnGateList = "https://www.vpngate.net/api/iphone/"

// The relays of the project itself. A volunteer picks the host name of a relay, not its network.
var vpnGateOwn = netip.MustParsePrefix("219.100.36.0/22")
var vpnGateCountry = regexp.MustCompile("^[A-Z]{2}$")

const vpnGateRemotes = 16

// Most relays know only AES-128-CBC, which the profile parser refuses for everybody.
// The stored profile names these two and providerConfig adds the old one for this provider.
const vpnGateCiphers = "cipher AES-128-GCM\ndata-ciphers AES-128-GCM:AES-256-GCM\n"

type vpnGateRelay struct {
	country, remote, ca, cert, key string
	own                            bool
}

func vpnGateRelays(ctx context.Context, c *http.Client) ([]vpnGateRelay, error) {
	raw, err := providerPublicGET(ctx, c, vpnGateList, 8<<20)
	if err != nil {
		return nil, err
	}
	var out []vpnGateRelay
	for line := range strings.Lines(string(raw)) {
		row := strings.Split(line, ",") // the list writes a comma inside a name as "_" and quotes nothing
		// HostName,IP,Score,Ping,Speed,CountryLong,CountryShort,…,OpenVPN_ConfigData_Base64
		if len(row) < 15 || !providerPublicIP(row[1]) || !vpnGateCountry.MatchString(row[6]) {
			continue
		}
		file, err := base64.StdEncoding.DecodeString(strings.TrimSpace(row[len(row)-1]))
		if err != nil || len(file) > 32<<10 {
			continue
		}
		text := strings.Replace(strings.ReplaceAll(string(file), "\r\n", "\n"), "cipher AES-128-CBC\ndata-ciphers AES-128-CBC\n", vpnGateCiphers, 1)
		ep, err := providerEndpoint("openvpn", text, "")
		if err != nil {
			continue
		}
		if ep["server"] != row[1] || ep["auth"] != "SHA1" {
			continue
		}
		tls := ep["tls"].(map[string]any)
		cert, _ := tls["client_certificate"].(string)
		key, _ := tls["client_key"].(string)
		if cert == "" || key == "" {
			continue
		}
		v := vpnGateRelay{row[6], fmt.Sprintf("remote %s %d %s", row[1], ep["server_port"], ep["network"]), tls["certificate"].(string), cert, key, vpnGateOwn.Contains(netip.MustParseAddr(row[1]))}
		// one profile holds one identity, so a relay with another one cannot join it
		if len(out) > 0 && (v.ca != out[0].ca || v.cert != out[0].cert || v.key != out[0].key) {
			continue
		}
		out = append(out, v)
	}
	if len(out) == 0 {
		return nil, errors.New("no compatible VPN Gate servers")
	}
	return out, nil
}

// ListVPNGateCountries starts with the country that has the most relays.
func ListVPNGateCountries(ctx context.Context, c *http.Client) ([]string, error) {
	relays, err := vpnGateRelays(ctx, c)
	if err != nil {
		return nil, err
	}
	count := map[string]int{}
	for _, r := range relays {
		count[r.country]++
	}
	return slices.SortedFunc(maps.Keys(count), func(a, b string) int {
		return cmp.Or(count[b]-count[a], strings.Compare(a, b))
	}), nil
}

// ProvisionVPNGate puts several relays into one profile, in random order: single
// relays refuse sessions or disappear, and the core then goes on to the next one.
// shortcut: the relays stay those of the day of creation, refresh them on a schedule if a country runs dry.
func ProvisionVPNGate(ctx context.Context, c *http.Client, i Instance, country string) (Instance, error) {
	if country != "" && !vpnGateCountry.MatchString(country) || i.Options["extra"] != "" {
		return Instance{}, errors.New("choose a listed VPN Gate country")
	}
	relays, err := vpnGateRelays(ctx, c)
	if err != nil {
		return Instance{}, err
	}
	first := relays[0]
	relays = slices.DeleteFunc(relays, func(r vpnGateRelay) bool {
		return country == "" && !r.own || country != "" && r.country != country
	})
	if len(relays) == 0 {
		return Instance{}, errors.New("no VPN Gate server for this choice now, choose another country")
	}
	raw := "client\ndev tun\nnobind\nremote-random\n"
	for _, r := range relays[:min(len(relays), vpnGateRemotes)] {
		raw += r.remote + "\n"
	}
	// The CA is a public one, so the name is what tells a relay from any other site.
	raw += "remote-cert-tls server\nverify-x509-name opengw.net name\nauth SHA1\n" + vpnGateCiphers
	raw += "<ca>\n" + first.ca + "\n</ca>\n<cert>\n" + first.cert + "\n</cert>\n<key>\n" + first.key + "\n</key>\n"
	i.Options = maps.Clone(i.Options)
	i.Options["profile"], i.Options["country"] = raw, relays[0].country
	if _, _, err = providerConfig(i, false); err != nil {
		return Instance{}, errors.New("invalid VPN Gate profile")
	}
	return i, nil
}

// A relay forgets a client that was silent for about a minute: the tunnel stays up
// and nothing passes any more. So the panel opens a connection through it in time,
// and starts the core again, with another relay, when none got through for a while.
const vpnGateEvery, vpnGateGiveUp = 20 * time.Second, time.Minute

func (c *child) vpnGateDue(i Instance) bool {
	if i.Kind != VPN || i.Options["provider"] != "vpngate" || time.Since(c.relayTried) < vpnGateEvery {
		return false
	}
	c.relayTried = time.Now()
	return true
}

func (c *child) vpnGateChecked(answers bool) {
	last := c.started
	if c.relaySeen.After(last) {
		last = c.relaySeen
	}
	if answers {
		c.relaySeen = time.Now()
	} else if time.Since(last) > vpnGateGiveUp {
		c.stop() // the next Tick starts it
		c.event("the relay does not answer, trying another one")
	}
}

func vpnGateAnswers(i Instance) bool {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	d, err := proxy.SOCKS5("tcp", addr(i), nil, &net.Dialer{})
	if err != nil {
		return false
	}
	conn, err := d.(proxy.ContextDialer).DialContext(ctx, "tcp", "1.1.1.1:443")
	if err != nil {
		return false
	}
	conn.Close()
	return true
}
