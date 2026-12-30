package coremgr

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"time"
)

// All URLs are built from fixed provider origins and validated server labels.
// Never send panel cookies or VPN credentials when retrieving public metadata.
func providerPublicGET(ctx context.Context, client *http.Client, target string, limit int64) ([]byte, error) {
	cache, _ := ctx.Value(catalogContext{}).(catalogData)
	key := catalogKey(target)
	if raw := cache.read[key]; len(raw) > 0 && int64(len(raw)) <= limit {
		return raw, nil
	}
	ctx, cancel := context.WithTimeout(ctx, 25*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	failure := errors.New("public VPN metadata unavailable")
	if err != nil || client == nil || req.URL.Scheme != "https" || req.URL.User != nil {
		return nil, failure
	}
	c := *client
	c.Jar = nil
	c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	resp, err := c.Do(req)
	if err != nil {
		return nil, failure
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK || resp.ContentLength > limit {
		return nil, failure
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil || len(data) == 0 || int64(len(data)) > limit {
		return nil, failure
	}
	if cache.write != nil {
		cache.write[key] = data
	}
	return data, nil
}

var nordRelay = regexp.MustCompile("^[a-z]{2}[0-9]{1,7}[.]nordvpn[.]com$")
var errNord = errors.New("NordVPN OpenVPN profile unavailable or incompatible")

// Only request the fields needed to identify currently available standard
// OpenVPN relays. Keep manual and recommended selection independent of this list.
// https://github.com/NordSecurity/nordvpn-linux/blob/33d02856753a7531fa5b283d9af2e1f658fdc9ab/core/urls.go
const nordCatalog = "https://api.nordvpn.com/v1/servers?limit=25000&filters%5Bservers.status%5D=online&fields%5Bservers.hostname%5D&fields%5Bservers.status%5D&fields%5Bservers.technologies.identifier%5D&fields%5Bservers.technologies.pivot.status%5D"

type nordServer struct {
	Hostname, Status, Station string
	Locations                 []struct {
		Country struct {
			Code string
			City struct {
				DNS string `json:"dns_name"`
			}
		}
	}
	Technologies []struct {
		Identifier string
		Metadata   []struct{ Name, Value string }
		Pivot      struct{ Status string }
	}
}

func nordServers(ctx context.Context, client *http.Client, target string) ([]nordServer, error) {
	raw, err := providerPublicGET(ctx, client, target, 12<<20)
	if err != nil {
		return nil, err
	}
	var rows []nordServer
	if json.Unmarshal(raw, &rows) != nil || len(rows) > 25000 {
		return nil, errors.New("invalid NordVPN server catalog")
	}
	return slices.DeleteFunc(rows, func(row nordServer) bool { return row.Status != "online" || !nordRelay.MatchString(row.Hostname) }), nil
}

func ListNordRelays(ctx context.Context, client *http.Client) ([]string, error) {
	rows, err := nordServers(ctx, client, nordCatalog)
	if err != nil {
		return nil, err
	}
	locations, err := nordLocations(rows)
	if err != nil {
		return nil, err
	}
	out := make([]string, len(locations))
	for i, r := range locations {
		out[i] = r.Host
	}
	return out, nil
}
func nordLocations(rows []nordServer) ([]RelayLocation, error) {
	var out []RelayLocation
	for _, row := range rows {
		var udp, tcp bool
		for _, tech := range row.Technologies {
			if tech.Pivot.Status != "online" {
				continue
			}
			switch tech.Identifier {
			case "openvpn_udp":
				udp = true
			case "openvpn_tcp":
				tcp = true
			}
		}
		if udp {
			l := nordLocation(row)
			l.Host += "/udp"
			out = append(out, l)
		}
		if tcp {
			l := nordLocation(row)
			l.Host += "/tcp"
			out = append(out, l)
		}
	}
	if len(out) == 0 {
		return nil, errNord
	}
	slices.SortFunc(out, func(a, b RelayLocation) int { return strings.Compare(a.Host, b.Host) })
	return slices.CompactFunc(out, func(a, b RelayLocation) bool { return a.Host == b.Host }), nil
}

// ProvisionNord uses the public CDN documented by NordVPN for manual connections.
// The selected service credentials are consumed only in the OpenVPN session.
func ProvisionNord(ctx context.Context, client *http.Client, i Instance, relay string) (Instance, error) {
	host, network, err := serviceRelay(i, "nord", relay)
	if err != nil {
		return Instance{}, err
	}
	if host == "" || host == "auto" {
		const recommendations = "https://api.nordvpn.com/v1/servers/recommendations?limit=1&filters%5Bservers_technologies%5D%5Bidentifier%5D=openvpn_"
		data, err := providerPublicGET(ctx, client, recommendations+network, 128<<10)
		var rows []struct{ Hostname, Status string }
		if err != nil || json.Unmarshal(data, &rows) != nil || len(rows) != 1 || rows[0].Status != "online" {
			return Instance{}, errors.New("NordVPN recommendation unavailable, choose a server manually")
		}
		host = rows[0].Hostname
	}
	if !nordRelay.MatchString(host) {
		return Instance{}, errors.New("expected a NordVPN server hostname with optional /udp or /tcp")
	}
	target := "https://downloads.nordcdn.com/configs/files/ovpn_" + network + "/servers/" + host + "." + network + ".ovpn"
	data, err := providerPublicGET(ctx, client, target, 128<<10)
	if err != nil {
		return Instance{}, errNord
	}
	// Only discard the stock TUN buffer and ping scheduling hints that do
	// not apply to a userspace endpoint. Preserve all security directives.
	raw := strings.ReplaceAll(string(data), "\r\n", "\n")
	for _, line := range []string{"tun-mtu-extra 32", "ping-timer-rem"} {
		raw = strings.Replace(raw, "\n"+line+"\n", "\n", 1)
	}
	ep, err := providerEndpoint("openvpn", raw, i.Options["extra"])
	if err != nil || ep["username"] == nil {
		return Instance{}, errNord
	}
	tls, _ := ep["tls"].(map[string]any)
	if tls["server_name"] != "CN="+host || tls["server_name_type"] != "subject" {
		return Instance{}, errNord
	}
	servers, ok := ep["servers"].([]any)
	if !ok {
		servers = []any{ep}
	}
	for _, item := range servers {
		server, _ := item.(map[string]any)
		address, _ := server["server"].(string)
		if !providerPublicIP(address) || server["network"] != network {
			return Instance{}, errNord
		}
	}
	i.Options = maps.Clone(i.Options)
	i.Options["profile"] = raw
	return i, nil
}

func providerPublicIP(host string) bool {
	ip, err := netip.ParseAddr(host)
	if err != nil || !ip.Is4() || !ip.IsGlobalUnicast() || ip.IsPrivate() {
		return false
	}
	b := ip.As4()
	return b[0] != 0 && b[0] < 240 && !(b[0] == 100 && b[1] >= 64 && b[1] < 128)
}

func serviceRelay(i Instance, provider, relay string) (string, string, error) {
	_, err := providerCredentials(i.Options["extra"])
	if err != nil || i.Kind != VPN || i.Options["provider"] != provider || i.Options["method"] != "openvpn" || i.Options["profile"] != "" {
		return "", "", errors.New("choose OpenVPN and provide service credentials")
	}
	host, network, explicit := strings.Cut(strings.ToLower(strings.TrimSpace(relay)), "/")
	if !explicit {
		network = "udp"
	}
	if network != "tcp" && network != "udp" {
		return "", "", errors.New("expected /tcp or /udp")
	}
	return host, network, nil
}

// The two upstream files are independently pinned. Only the public CA and
// shared TLS wrapper are read. Never evaluate downloaded Python source.
const protonSource = "https://raw.githubusercontent.com/ProtonVPN/python-proton-vpn-api-core/15190265d80c52ba67009f45d96dadaf7f1d104a/proton/vpn/"

func ProvisionProton(ctx context.Context, client *http.Client, i Instance, relay string) (Instance, error) {
	host, network, err := serviceRelay(i, "proton", relay)
	if err != nil {
		return Instance{}, err
	}
	host, domain, verify := strings.Cut(host, "@")
	var identity string
	if verify {
		if !dnsName(domain) || !strings.HasSuffix(domain, ".protonvpn.net") {
			return Instance{}, errors.New("expected a Proton VPN relay certificate name")
		}
		identity = "verify-x509-name " + domain + " name\n"
	}
	if !providerPublicIP(host) {
		return Instance{}, errors.New("expected a public Proton VPN server IPv4 address with optional /udp or /tcp")
	}
	ca, err := providerPinnedGET(ctx, client, protonSource+"connection/constants.py", "a20bdf017124ba5ac1563f5bd4b2a361b1ff3f988ee2825c6d70bb05b8139a12")
	if err != nil {
		return Instance{}, err
	}
	config, err := providerPinnedGET(ctx, client, protonSource+"backend/networkmanager/protocol/openvpn/openvpn.py", "e0bfe4197289e125039f58f02ddb1b79bd2ba8df793107857ef549ba13070783")
	if err != nil {
		return Instance{}, err
	}
	first, last := strings.Index(ca, "-----BEGIN CERTIFICATE-----"), strings.Index(ca, "-----END CERTIFICATE-----")
	_, part, start := strings.Cut(config, "<tls-crypt>")
	wrap, _, end := strings.Cut(part, "</tls-crypt>")
	if first < 0 || last <= first || !start || !end {
		return Instance{}, errors.New("invalid Proton VPN public material")
	}
	port := 1194
	if network == "tcp" {
		port = 443
	}
	raw := fmt.Sprintf(`client
dev tun
proto %s
remote %s %d
nobind
remote-cert-tls server
%sauth-user-pass
cipher AES-256-GCM
reneg-sec 0
<ca>
%s
</ca>
<tls-crypt>
%s
</tls-crypt>
`, network, host, port, identity, ca[first:last+len("-----END CERTIFICATE-----")], strings.TrimSpace(wrap))
	if _, err = providerEndpoint("openvpn", raw, i.Options["extra"]); err != nil {
		return Instance{}, errors.New("invalid Proton VPN service profile")
	}
	i.Options = maps.Clone(i.Options)
	i.Options["profile"] = raw
	return i, nil
}

// The public Gluetun directory supplies coordinates only. The profile still
// uses Proton's pinned CA, TLS wrapper and the selected server identity.
type RelayLocation struct{ Host, Country, City string }

func ListProtonRelays(ctx context.Context, client *http.Client) ([]string, error) {
	rows, err := ListProtonLocations(ctx, client)
	if err != nil {
		return nil, err
	}
	hosts := make([]string, len(rows))
	for n, r := range rows {
		hosts[n] = r.Host
	}
	return hosts, nil
}
func ListProtonLocations(ctx context.Context, client *http.Client) ([]RelayLocation, error) {
	const directory = "https://raw.githubusercontent.com/qdm12/gluetun-servers/main/pkg/servers/protonvpn.json"
	raw, err := providerPublicGET(ctx, client, directory, 4<<20)
	if err != nil {
		return nil, err
	}
	var catalog struct {
		Version int
		Servers []struct {
			VPN, Hostname, Country, City string
			IPs                          []string
			TCP, UDP                     bool
		}
	}
	bad := errors.New("Gluetun directory unavailable or incompatible; enter a Proton server manually")
	if json.Unmarshal(raw, &catalog) != nil || catalog.Version != 4 {
		return nil, bad
	}
	hosts := map[string]RelayLocation{}
	for _, server := range catalog.Servers {
		host := strings.ToLower(server.Hostname)
		if server.VPN != "openvpn" || !dnsName(host) || !strings.HasSuffix(host, ".protonvpn.net") {
			continue
		}
		for _, ip := range server.IPs {
			if !providerPublicIP(ip) {
				continue
			}
			address := ip + "@" + host
			if server.UDP {
				hosts[address+"/udp"] = RelayLocation{address + "/udp", server.Country, server.City}
			}
			if server.TCP {
				hosts[address+"/tcp"] = RelayLocation{address + "/tcp", server.Country, server.City}
			}
			if len(hosts) > 32768 {
				return nil, bad
			}
		}
	}
	if len(hosts) == 0 {
		return nil, bad
	}
	list := make([]RelayLocation, 0, len(hosts))
	for _, host := range slices.Sorted(maps.Keys(hosts)) {
		list = append(list, hosts[host])
	}
	return list, nil
}
