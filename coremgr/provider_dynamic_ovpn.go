package coremgr

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"math/rand/v2"
	"net/http"
	"slices"
	"strings"
)

func dynamicOpenVPNSupported(base Instance) bool {
	return base.Options["revoked"] == "" && base.Options["profile"] != "" && shareable(base)
}

// Build a fresh, ephemeral endpoint. Only the account credentials and the
// transport are reused; never graft a catalog host onto an imported TLS profile.
func dynamicOpenVPN(ctx context.Context, c *http.Client, base Instance, skip map[string]bool) (Instance, string, error) {
	if !dynamicOpenVPNSupported(base) {
		return Instance{}, "", errLink
	}
	ep, err := providerEndpoint("openvpn", base.Options["profile"], base.Options["extra"])
	if err != nil {
		return Instance{}, "", errLink
	}
	server := ep
	if servers, ok := ep["servers"].([]any); ok && len(servers) > 0 {
		server, _ = servers[0].(map[string]any)
	}
	current, _ := server["server"].(string)
	network, _ := server["network"].(string)
	network = strings.TrimSuffix(network, "4")
	if network != "tcp" && network != "udp" {
		return Instance{}, "", errLink
	}
	i := base
	i.Options = maps.Clone(base.Options)
	delete(i.Options, "profile")
	delete(i.Options, "country")
	delete(i.Options, "city")

	// Reservoir sampling avoids repeatedly hitting the first alphabetical region.
	var selected string
	n := 0
	consider := func(id string) {
		if skip[id] {
			return
		}
		n++
		if rand.IntN(n) == 0 {
			selected = id
		}
	}
	var provision func(context.Context, *http.Client, Instance, string) (Instance, error)
	switch i.Options["provider"] {
	case "nord", "proton":
		var rows []RelayLocation
		if i.Options["provider"] == "nord" {
			rows, err = ListNordLocations(ctx, c, "openvpn")
			provision = ProvisionNord
			tls, _ := ep["tls"].(map[string]any)
			subject, _ := tls["server_name"].(string)
			current = strings.TrimPrefix(subject, "CN=")
		} else {
			rows, err = ListProtonLocations(ctx, c)
			provision = ProvisionProton
		}
		for _, row := range rows {
			host, mode, _ := strings.Cut(row.Host, "/")
			address, _, _ := strings.Cut(host, "@")
			if mode == network && address != current {
				consider(row.Host)
				if selected == row.Host {
					i.Options["country"], i.Options["city"] = row.Country, row.City
				}
			}
		}
	case "windscribe":
		nodes, e := windscribeNodes(ctx, c)
		if e != nil {
			return Instance{}, "", e
		}
		for host, node := range nodes {
			if node.ip != current {
				consider(host + "/" + network)
			}
		}
		provision = ProvisionWindscribe
	case "surfshark", "torguard":
		var hosts []string
		if i.Options["provider"] == "surfshark" {
			files, e := surfsharkRelays(ctx, c)
			if e != nil {
				return Instance{}, "", e
			}
			hosts = slices.Collect(maps.Keys(files))
			provision = func(_ context.Context, _ *http.Client, x Instance, id string) (Instance, error) {
				raw, e := surfsharkProfile(files[id], x.Options["extra"])
				if e != nil {
					return Instance{}, e
				}
				x.Options["profile"] = raw
				return x, nil
			}
		} else {
			hosts, err = ListTorGuardRelays(ctx, c, "openvpn")
			provision = ProvisionTorGuard
		}
		suffix := "_" + network + ".ovpn"
		for _, host := range hosts {
			if strings.HasSuffix(host, suffix) && host != current+suffix {
				consider(host)
			}
		}
	default:
		return Instance{}, "", errLink
	}
	if err != nil {
		return Instance{}, "", err
	}
	if selected == "" {
		return Instance{}, "", errors.New("no other compatible OpenVPN relay")
	}
	next, err := provision(ctx, c, i, selected)
	if err != nil {
		return Instance{}, selected, err
	}
	return next, selected, nil
}

// A single authorized multi-remote file can also supply candidate servers
// when there is no provider API. Keep the parsed TLS policy intact.
func openVPNRemotes(i Instance) []any {
	if i.Options["method"] != "openvpn" || !strings.Contains(i.Options["profile"], "remote ") {
		return nil
	}
	ep, err := providerEndpoint("openvpn", i.Options["profile"], i.Options["extra"])
	if err != nil {
		return nil
	}
	remotes, _ := ep["servers"].([]any)
	return remotes
}

func fileOpenVPN(i Instance, skip map[string]bool) (Instance, string, error) {
	remotes := openVPNRemotes(i)
	for _, idx := range rand.Perm(len(remotes)) {
		id := fmt.Sprintf("OpenVPN #%d", idx+1)
		if !skip[id] {
			i.remoteIndex = idx + 1
			return i, id, nil
		}
	}
	return Instance{}, "", errCatalog
}
