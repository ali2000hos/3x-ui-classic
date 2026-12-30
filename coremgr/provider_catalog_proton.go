package coremgr

import (
	"context"
	"encoding/json"
	"math/rand/v2"
	"net/http"
	"slices"
	"strconv"
	"strings"
)

// Proton's full /vpn/v1/logicals list requires a VPN-scoped session. The
// Android app ships a smaller set, including protocol-specific entry IPs.
// Never accept replacement keys from an unauthenticated third-party list.
const protonBundled = "https://raw.githubusercontent.com/ProtonVPN/android-app/master/app/src/main/assets/GuestHoleServers.json"
const protonDirectory = "https://raw.githubusercontent.com/qdm12/gluetun-servers/main/pkg/servers/protonvpn.json"

func protonDynamicSupported(i Instance) bool {
	if i.Options["provider"] != "proton" {
		return false
	}
	_, err := dynamicWGPeer(i)
	return err == nil
}

// Treat unrecognized source profiles as free. A paid directory match is
// only a candidate filter: the service still authorizes each connection.
func protonPaidSource(ctx context.Context, c *http.Client, ip, key string) bool {
	raw, err := providerPublicGET(ctx, c, protonDirectory, 4<<20)
	var list struct {
		Version int
		Servers []struct {
			VPN, Hostname, WGPubKey string
			Free                    bool
			IPs                     []string
		}
	}
	if err != nil || json.Unmarshal(raw, &list) != nil || list.Version != 4 {
		return false
	}
	for _, r := range list.Servers {
		if r.VPN == "wireguard" && strings.HasSuffix(r.Hostname, ".protonvpn.net") && r.WGPubKey == key && slices.Contains(r.IPs, ip) {
			return !r.Free
		}
	}
	return false
}

func protonDynamic(ctx context.Context, c *http.Client, base Instance, skip map[string]bool) (Instance, string, error) {
	if !protonDynamicSupported(base) {
		return Instance{}, "", errDynamicWG
	}
	ep, _, _ := providerWireGuard(base.Options["profile"])
	peer := ep["peers"].([]any)[0].(map[string]any)
	ip, key := peer["address"].(string), peer["public_key"].(string)
	raw, err := providerPublicGET(ctx, c, protonBundled, 1<<20)
	var logicals []struct {
		Status, Features  int
		Tier              *int
		ExitCountry, City string
		Servers           []struct {
			Status                           int
			EntryIP, Domain, X25519PublicKey string
			EntryPerProtocol                 map[string]struct {
				IPv4  string
				Ports []uint16
			}
		}
	}
	if err != nil || json.Unmarshal(raw, &logicals) != nil {
		return Instance{}, "", errDynamicWG
	}
	paid := protonPaidSource(ctx, c, ip, key)
	// Android DefaultPortsConfig and ConnectingDomain resolve overrides first.
	tcp := base.Options["method"] == "wg-tcp"
	protocol, port := "WireGuardUDP", 51820
	if tcp {
		protocol, port = "WireGuardTCP", 443
	}
	var selected RelayLocation
	var endpoint, public, extra string
	seen := map[string]bool{}
	for _, l := range logicals {
		if l.Status != 1 || l.Tier == nil || (*l.Tier != 0 && (!paid || *l.Tier != 2)) || l.Features&3 != 0 {
			continue
		}
		for _, r := range l.Servers {
			if r.Status != 1 || !strings.HasSuffix(r.Domain, ".protonvpn.net") || !dnsName(r.Domain) || !nordWireGuardKey(r.X25519PublicKey) || r.X25519PublicKey == key {
				continue
			}
			host, p := r.EntryIP, port
			if entry, ok := r.EntryPerProtocol[protocol]; ok {
				host = entry.IPv4
				if len(entry.Ports) > 0 {
					p = int(entry.Ports[0])
				}
			}
			if p == 0 || !providerPublicIP(host) || skip[host] || seen[host] || host == ip {
				continue
			}
			seen[host] = true
			if rand.IntN(len(seen)) != 0 {
				continue
			}
			selected = RelayLocation{host, l.ExitCountry, l.City}
			endpoint, public = host+":"+strconv.Itoa(p), r.X25519PublicKey
			if tcp {
				extra = `{"endpoint":"` + endpoint + `"}`
			}
		}
	}
	if endpoint == "" {
		return Instance{}, "", errDynamicWG
	}
	return replaceWGPeer(base, selected, endpoint, public, extra)
}
