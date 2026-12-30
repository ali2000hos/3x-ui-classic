package coremgr

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"regexp"
	"slices"
	"strings"
)

const nordWireGuardCatalog = nordCatalog + "&fields%5Bservers.station%5D&fields%5Bservers.technologies.metadata%5D&fields%5Bservers.locations.country.code%5D&fields%5Bservers.locations.country.city.dns_name%5D"

var errNordWireGuard = errors.New("NordVPN WireGuard key or selected relay unavailable. Check plan access or import an authorized WireGuard profile")
var nordCity = regexp.MustCompile("^[a-z0-9][a-z0-9-]{0,62}$")

type nordPeer struct{ station, key, country, city string }

func nordWireGuardKey(raw string) bool {
	if len(raw) != 44 {
		return false
	}
	key, err := base64.StdEncoding.Strict().DecodeString(raw)
	return err == nil && len(key) == 32 && [32]byte(key) != [32]byte{}
}

func nordWireGuardPeers(ctx context.Context, c *http.Client) (map[string]nordPeer, error) {
	rows, err := nordServers(ctx, c, nordWireGuardCatalog)
	if err != nil {
		return nil, err
	}
	peers := make(map[string]nordPeer)
	for _, r := range rows {
		if !providerPublicIP(r.Station) {
			continue
		}
		for _, t := range r.Technologies {
			if t.Identifier != "wireguard_udp" || t.Pivot.Status != "online" {
				continue
			}
			for _, m := range t.Metadata {
				if m.Name != "public_key" || !nordWireGuardKey(m.Value) {
					continue
				}
				peer := nordPeer{station: r.Station, key: m.Value}
				loc := nordLocation(r)
				peer.country, peer.city = loc.Country, loc.City
				if prior, ok := peers[r.Hostname]; ok && prior != peer {
					return nil, errNordWireGuard
				}
				peers[r.Hostname] = peer
			}
		}
	}
	if len(peers) == 0 {
		return nil, errNordWireGuard
	}
	return peers, nil
}

func ListNordWireGuardRelays(ctx context.Context, c *http.Client) ([]string, error) {
	peers, err := nordWireGuardPeers(ctx, c)
	if err != nil {
		return nil, err
	}
	return slices.Sorted(maps.Keys(peers)), nil
}

// NordSecurity/nordvpn-linux daemon/vpn/nordlynx and daemon/dns/nameservers.go.
// Only the userspace WireGuard tunnel is configured. No host routing or app services.
func provisionNordWireGuard(ctx context.Context, c *http.Client, i Instance, relay string) (Instance, error) {
	key := i.Options["extra"]
	if i.Kind != VPN || i.Options["provider"] != "nord" || i.Options["method"] != "wireguard" || i.Options["profile"] != "" || !nordWireGuardKey(key) || !nordRelay.MatchString(relay) {
		return Instance{}, errNordWireGuard
	}
	peers, err := nordWireGuardPeers(ctx, c)
	if err != nil {
		return Instance{}, err
	}
	p, ok := peers[relay]
	if !ok {
		return Instance{}, errNordWireGuard
	}
	i.Options = maps.Clone(i.Options)
	for k, v := range map[string]string{"country": p.country, "city": p.city} {
		if i.Options[k] == "" {
			i.Options[k] = v
		}
	}
	delete(i.Options, "extra")
	i.Options["profile"] = fmt.Sprintf(`[Interface]
PrivateKey = %s
Address = 10.5.0.2/16
DNS = 103.86.96.100
[Peer]
PublicKey = %s
AllowedIPs = 0.0.0.0/0
Endpoint = %s:51820
`, key, p.key, p.station)
	if _, _, err = providerConfig(i, false); err != nil {
		return Instance{}, errNordWireGuard
	}
	return i, nil
}

func nordLocation(r nordServer) RelayLocation {
	loc := RelayLocation{Host: r.Hostname}
	if len(r.Locations) > 0 {
		country := r.Locations[0].Country
		code := strings.ToLower(country.Code)
		if len(code) == 2 && code[0] >= 'a' && code[0] <= 'z' && code[1] >= 'a' && code[1] <= 'z' {
			loc.Country = code
		}
		if nordCity.MatchString(country.City.DNS) {
			loc.City = country.City.DNS
		}
	}

	return loc
}

func ListNordLocations(ctx context.Context, c *http.Client, method string) ([]RelayLocation, error) {
	if method == "wireguard" {
		peers, err := nordWireGuardPeers(ctx, c)
		if err != nil {
			return nil, err
		}
		list := make([]RelayLocation, 0, len(peers))
		for _, host := range slices.Sorted(maps.Keys(peers)) {
			p := peers[host]
			list = append(list, RelayLocation{host, p.country, p.city})
		}
		return list, nil
	}
	if method != "openvpn" {
		return nil, errNord
	}
	rows, err := nordServers(ctx, c, nordCatalog+"&fields%5Bservers.locations.country.code%5D&fields%5Bservers.locations.country.city.dns_name%5D")
	if err != nil {
		return nil, err
	}
	return nordLocations(rows)
}
