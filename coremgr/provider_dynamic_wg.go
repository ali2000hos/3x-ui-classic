package coremgr

import (
	"context"
	"errors"
	"maps"
	"math/rand/v2"
	"net/http"
	"slices"
	"strings"
)

var errDynamicWG = errors.New("no compatible WireGuard relay available")

func dynamicWGPeer(base Instance) (string, error) {
	provider, method := ProviderOf(base)
	supported := method == "wireguard" && slices.Contains([]string{"nord", "surfshark", "windscribe", "proton"}, provider) ||
		provider == "proton" && method == "wg-tcp" ||
		provider == "mullvad" && slices.Contains([]string{"wireguard", "wg-socks", "lwo", "quic", "udp2tcp", "shadowsocks"}, method)
	if !supported || base.Options["revoked"] != "" {
		return "", errDynamicWG
	}
	ep, _, err := providerWireGuard(base.Options["profile"])
	if err != nil {
		return "", errDynamicWG
	}
	peer := ep["peers"].([]any)[0].(map[string]any)
	// A peer-specific shared secret cannot be transferred to a different peer.
	if peer["pre_shared_key"] != nil && provider != "windscribe" {
		return "", errDynamicWG
	}
	return peer["address"].(string), nil
}

func dynamicWGSupported(base Instance) bool {
	_, err := dynamicWGPeer(base)
	return err == nil && (base.Options["provider"] == "nord" || base.Options["provider"] == "mullvad")
}

// Only public catalog GETs. Keep the registered interface, including its DNS,
// private key, tunnel addresses and allowed IP policy, in this process.
func dynamicWG(ctx context.Context, c *http.Client, base Instance, skip map[string]bool) (Instance, string, error) {
	current, err := dynamicWGPeer(base)
	if err != nil {
		return Instance{}, "", err
	}
	provider, method := ProviderOf(base)
	var selected RelayLocation
	var endpoint, key, extra string
	n := 0
	consider := func(loc RelayLocation, addr, public, transport string) {
		if skip[loc.Host] || !nordWireGuardKey(public) {
			return
		}
		if addr == current {
			if n != 0 {
				return
			}
		} else {
			n++
			if rand.IntN(n) != 0 {
				return
			}
		}
		selected, endpoint, key, extra = loc, addr+":51820", public, transport
	}
	if provider == "mullvad" {
		list, err := ListMullvadRelays(ctx, c)
		if err != nil {
			return Instance{}, "", err
		}
		for _, r := range list {
			if slices.Contains(r.Methods, method) {
				addr, _, _ := strings.Cut(r.endpoint, ":")
				consider(RelayLocation{r.Host, r.Country, r.City}, addr, r.key, r.extra[method])
			}
		}
	} else {
		peers, err := nordWireGuardPeers(ctx, c)
		if err != nil {
			return Instance{}, "", err
		}
		for host, p := range peers {
			consider(RelayLocation{host, p.country, p.city}, p.station, p.key, "")
		}
	}
	if selected.Host == "" {
		return Instance{}, "", errDynamicWG
	}
	return replaceWGPeer(base, selected, endpoint, key, extra)
}

func replaceWGPeer(base Instance, selected RelayLocation, endpoint, key, extra string) (Instance, string, error) {
	lines := strings.Split(base.Options["profile"], "\n")
	for idx, line := range lines {
		field, _, _ := strings.Cut(line, "=")
		switch strings.ToLower(strings.TrimSpace(field)) {
		case "publickey":
			lines[idx] = "PublicKey = " + key
		case "endpoint":
			lines[idx] = "Endpoint = " + endpoint
		}
	}
	base.Options = maps.Clone(base.Options)
	base.Options["country"], base.Options["city"] = selected.Country, selected.City
	base.Options["profile"], base.Options["extra"] = strings.Join(lines, "\n"), extra
	if _, _, err := providerConfig(base, false); err != nil {
		return Instance{}, "", errDynamicWG
	}
	return base, selected.Host, nil
}
