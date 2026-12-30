package coremgr

import (
	"context"
	"net/http"
	"strings"
)

// Only the existing public metadata reader sees these bytes. No authenticated
// HTTP response or private subscription is shared across profiles.
type catalogContext struct{}
type catalogData struct {
	read, write map[string][]byte
}

func catalogKey(target string) string {
	for _, prefix := range []string{windFreeWGURL, "https://assets.windscribe.com/serverlist/mob-v2/1/"} {
		if strings.HasPrefix(target, prefix) {
			return prefix
		}
	}
	return target
}
func publicSync(i Instance) bool {
	if i.Kind != VPN || i.Options["plan"] != "" || i.Options["revoked"] != "" {
		return false
	}
	switch i.Options["method"] {
	case "openvpn":
		return dynamicOpenVPNSupported(i)
	case "v2ray":
		return i.Options["extra"] != "" && subscriptionSupported(i)
	}
	return dynamicSupported(i)
}

func loadCatalog(ctx context.Context, c *http.Client, i Instance) (map[string][]byte, int, error) {
	if !publicSync(i) {
		return nil, 0, errCatalog
	}
	p, method := ProviderOf(i)
	if method == "v2ray" {
		servers, links, e := ProviderFeed(i.Options["extra"], "")
		if e != nil || len(servers) == 0 || links == "" || len(links) > 1<<20 || strings.Count(strings.TrimSpace(links), "\n") >= 512 {
			return nil, 0, errCatalog
		}
		i.Options["planFeed"] = links
		return nil, len(servers), nil
	}
	data := make(map[string][]byte)
	ctx = context.WithValue(ctx, catalogContext{}, catalogData{write: data})
	var list []string
	var err error
	var count int
	switch p {
	case "mullvad":
		rows, e := ListMullvadRelays(ctx, c)
		err = e
		for _, row := range rows {
			for _, m := range row.Methods {
				if m == method {
					count++
					break
				}
			}
		}
	case "torguard":
		list, err = ListTorGuardRelays(ctx, c, method)
	case "nord":
		if method == "socks5" {
			_, _, err = nordSOCKS(ctx, c, i, nil)
		} else {
			rows, e := ListNordLocations(ctx, c, method)
			count, err = len(rows), e
		}
	case "surfshark", "proton", "windscribe":
		if method != "openvpn" {
			_, _, err = buildExit(ctx, c, i, nil)
		} else if p == "surfshark" {
			list, err = ListSurfsharkRelays(ctx, c)
		} else if p == "windscribe" {
			list, err = ListWindscribeRelays(ctx, c)
		} else {
			rows, e := ListProtonLocations(ctx, c)
			count, err = len(rows), e
		}
	default:
		return nil, 0, errCatalog
	}
	if err != nil || len(data) == 0 || list != nil && len(list) == 0 {
		return nil, 0, errCatalog
	}
	return data, count + len(list), nil
}
