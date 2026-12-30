package coremgr

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/mhsanaei/3x-ui/v2/internal/util/wireguard"
)

// Read only literal server choices in the official LuCI catalogs. Never run Lua.
const tgWGCatalog = "https://raw.githubusercontent.com/torguardvpn/tgwireguard2/main/files/usr/lib/lua/luci/model/cbi/torguard/tgwireguard2.lua"
const tgOVCatalog = "https://raw.githubusercontent.com/torguardvpn/tgopenvpn/main/luasrc/model/cbi/torguard/tgopenvpn.lua"

var tgServerLine = regexp.MustCompile(`^svr:value\("([a-z]{2,5}[0-9]?(?:[-.][a-z0-9]{1,12}){0,3}\.torguard\.com)",[ \t]*"([^"]{1,100})"\)$`)

var tgLabel = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9 .,'()/-]{0,99}$`)

type TorGuardLocation struct{ Host, Label string }

func ListTorGuardRelays(ctx context.Context, client *http.Client, method string) ([]string, error) {
	locations, err := ListTorGuardLocations(ctx, client, method)
	if err != nil {
		return nil, err
	}
	hosts := make([]string, len(locations))
	for n, location := range locations {
		hosts[n] = location.Host
	}
	return hosts, nil
}

// Host is the existing selection ID. A display label never determines where credentials go.
func ListTorGuardLocations(ctx context.Context, client *http.Client, method string) ([]TorGuardLocation, error) {
	var source string
	switch method {
	case "wireguard":
		source = tgWGCatalog
	case "openvpn":
		source = tgOVCatalog
	default:
		return nil, errors.New("unsupported TorGuard catalog")
	}
	raw, err := providerPublicGET(ctx, client, source, 128<<10)
	if err != nil {
		return nil, err
	}
	var relays []TorGuardLocation
	for line := range strings.SplitSeq(string(raw), "\n") {
		match := tgServerLine.FindStringSubmatch(strings.TrimSpace(line))
		if match == nil {
			continue
		}
		host, label := match[1], strings.TrimSpace(match[2])
		if !tgLabel.MatchString(label) {
			label = host
		}
		if method == "wireguard" {
			relays = append(relays, TorGuardLocation{host, label})
		} else {
			relays = append(relays, TorGuardLocation{host + "_tcp.ovpn", label + " · TCP"}, TorGuardLocation{host + "_udp.ovpn", label + " · UDP"})
		}
	}
	if len(relays) == 0 || len(relays) > 1024 {
		return nil, errors.New("TorGuard catalog unavailable or incompatible")
	}
	slices.SortStableFunc(relays, func(a, b TorGuardLocation) int { return cmp.Compare(a.Host, b.Host) })
	return slices.CompactFunc(relays, func(a, b TorGuardLocation) bool { return a.Host == b.Host }), nil
}

func ProvisionTorGuard(ctx context.Context, client *http.Client, i Instance, relay string) (Instance, error) {
	method := i.Options["method"]
	if client == nil || i.Kind != VPN || i.Options["provider"] != "torguard" || i.Options["profile"] != "" || i.Options["extra"] == "" || relay == "" || len(relay) > 96 {
		return Instance{}, errors.New("choose a listed TorGuard server and provide VPN service credentials")
	}
	relays, err := ListTorGuardRelays(ctx, client, method)
	if err != nil {
		return Instance{}, err
	}
	if !slices.Contains(relays, relay) {
		return Instance{}, errors.New("TorGuard server no longer listed")
	}
	i.Options = maps.Clone(i.Options)
	var raw string
	if method == "wireguard" {
		raw, err = tgWireGuard(ctx, client, relay, i.Options["extra"])
		delete(i.Options, "extra")
	} else {
		if _, err := providerCredentials(i.Options["extra"]); err != nil {
			return Instance{}, err
		}
		raw, err = tgOpenVPN(ctx, client, relay)
	}
	if err != nil {
		return Instance{}, err
	}
	if _, err = providerEndpoint(method, raw, i.Options["extra"]); err != nil {
		return Instance{}, errors.New("invalid TorGuard profile or service credentials")
	}
	i.Options["profile"] = raw
	return i, nil
}

func providerPinnedGET(ctx context.Context, client *http.Client, target, digest string) (string, error) {
	b, err := providerPublicGET(ctx, client, target, 32<<10)
	if err != nil || fmt.Sprintf("%x", sha256.Sum256(b)) != digest {
		return "", errors.New("OpenVPN authentication materials unavailable or changed")
	}
	return strings.TrimSpace(string(b)), nil
}

// Only the public CA and shared TLS-auth material. Pin both to the same
// upstream revision, and do not load scripts, logging or compression settings.
const tgMaterials = "https://raw.githubusercontent.com/torguardvpn/tgopenvpn/cfd9c4dcc0e8ac591c4933fb8955516b1b5b0561/root/etc/openvpn/torguard/"

const tgCaSHA256 = "aa6b918691149b7140c73efe6b8e67edeff56fb5c150f02d067ef61b1795329c"

const tgWrapperSHA256 = "3ea5601b6a5c202b3446c39b7ff2889c1b5a1b62031a70c12917a15ab1cd741d"

func tgOpenVPN(ctx context.Context, client *http.Client, relay string) (string, error) {
	ca, err := providerPinnedGET(ctx, client, tgMaterials+"ca.crt", tgCaSHA256)
	if err != nil {
		return "", err
	}
	wrap, err := providerPinnedGET(ctx, client, tgMaterials+"ta.key", tgWrapperSHA256)
	if err != nil {
		return "", err
	}
	host, network, _ := strings.Cut(strings.TrimSuffix(relay, ".ovpn"), "_")
	return fmt.Sprintf(`client
dev tun
proto %s
remote %s 1912
nobind
remote-cert-tls server
auth-user-pass
cipher AES-256-GCM
auth SHA256
reneg-sec 0
<ca>
%s
</ca>
key-direction 1
<tls-auth>
%s
</tls-auth>
`, network, host, ca, wrap), nil
}

func tgWireGuard(ctx context.Context, client *http.Client, host, extra string) (string, error) {
	credentials, err := providerCredentials(extra)
	if err != nil || strings.Contains(credentials.Username, ":") {
		return "", errors.New("invalid TorGuard service credentials")
	}
	private, public, err := wireguard.GenerateWireguardKeypair()
	if err != nil {
		return "", err
	}
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://"+host+":1443/api/v1/setup?public-key="+url.QueryEscape(public), nil)
	if err != nil {
		return "", errors.New("invalid TorGuard service URL")
	}
	req.SetBasicAuth(credentials.Username, credentials.Password)
	c := *client
	c.Jar = nil
	c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	resp, err := c.Do(req)
	if err != nil {
		return "", errors.New("TorGuard WireGuard request failed, check connectivity and TLS trust")
	}
	defer resp.Body.Close()
	switch resp.StatusCode {
	case http.StatusOK:
	case http.StatusUnauthorized:
		return "", errors.New("TorGuard sign-in failed: use your TorGuard app VPN username and password. Billing credentials may differ")
	case http.StatusForbidden:
		return "", errors.New("TorGuard denied WireGuard access. Check the plan and location")
	case http.StatusTooManyRequests:
		return "", errors.New("TorGuard rate limit reached. Wait before trying again")
	default:
		return "", errors.New("TorGuard rejected the WireGuard request")
	}
	var reply struct {
		Key     string      `json:"server_public_key"`
		Address string      `json:"client_ipv4"`
		Host    string      `json:"vpn_server_address"`
		Port    json.Number `json:"vpn_server_port"`
	}
	bad := errors.New("invalid TorGuard WireGuard registration response")
	data, err := io.ReadAll(io.LimitReader(resp.Body, (16<<10)+1))
	if err != nil || len(data) > 16<<10 || json.Unmarshal(data, &reply) != nil || strings.ContainsAny(reply.Key, "\r\n#") || len(reply.Key) != 44 || !dnsNumber(reply.Port.String(), 65535) {
		return "", bad
	}
	addr, _, cidr := strings.Cut(reply.Address, "/")
	if cidr {
		if _, err := netip.ParsePrefix(reply.Address); err != nil {
			return "", bad
		}
	}
	ip, err := netip.ParseAddr(addr)
	if err != nil || !ip.Is4() || !ip.IsGlobalUnicast() {
		return "", bad
	}
	if reply.Host != host && !providerPublicIP(reply.Host) {
		return "", bad
	}
	return fmt.Sprintf(`[Interface]
PrivateKey = %s
Address = %s/32
MTU = 1390
DNS = 1.1.1.1
[Peer]
PublicKey = %s
Endpoint = %s:%s
AllowedIPs = 0.0.0.0/0
PersistentKeepalive = 25
`, private, ip, reply.Key, reply.Host, reply.Port), nil
}
