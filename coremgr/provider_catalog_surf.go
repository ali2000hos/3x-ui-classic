package coremgr

import (
	"context"
	"encoding/json"
	"math/rand/v2"
	"net/http"
	"strconv"
	"strings"
	"time"
)

const surfWGCatalog = "https://api.surfshark.com/v4/server/clusters"

func surfDynamicPeer(i Instance) (map[string]any, error) {
	p, m := ProviderOf(i)
	if (p != "surfshark" && p != "windscribe") || m != "wireguard" || i.Options["revoked"] != "" || i.Options["extra"] != "" {
		return nil, errDynamicWG
	}
	ep, _, e := providerWireGuard(i.Options["profile"])
	if e != nil {
		return nil, errDynamicWG
	}
	peer := ep["peers"].([]any)[0].(map[string]any)
	if (peer["pre_shared_key"] != nil) != (p == "windscribe") {
		return nil, errDynamicWG
	}
	return peer, nil
}
func surfDynamicSupported(i Instance) bool {
	_, e := surfDynamicPeer(i)
	return e == nil
}

func surfDynamic(ctx context.Context, c *http.Client, base Instance, skip map[string]bool) (Instance, string, error) {
	peer, e := surfDynamicPeer(base)
	if e != nil {
		return Instance{}, "", e
	}
	if base.Options["provider"] == "windscribe" {
		return windWGDynamic(ctx, c, base, peer, skip)
	}
	raw, e := providerPublicGET(ctx, c, surfWGCatalog, 2<<20)
	if e != nil {
		return Instance{}, "", e
	}
	var rows []struct {
		ConnectionName, PubKey, CountryCode, Location, Type string
		TransitCluster                                      json.RawMessage
	}
	if json.Unmarshal(raw, &rows) != nil {
		return Instance{}, "", errDynamicWG
	}
	keys := map[string]string{}
	var chosen RelayLocation
	n := 0
	for _, row := range rows {
		h := strings.ToLower(row.ConnectionName)
		if row.Type != "generic" || (row.TransitCluster != nil && string(row.TransitCluster) != "null") || !dnsName(h) || !strings.HasSuffix(h, ".prod.surfshark.com") || !nordWireGuardKey(row.PubKey) || len(row.CountryCode) != 2 || row.Location == "" {
			continue
		}
		if old, ok := keys[h]; ok {
			if old != row.PubKey {
				return Instance{}, "", errDynamicWG
			}
			continue
		}
		keys[h] = row.PubKey
		// An exported profile may contain an IP while the catalog names the same peer.
		if skip[h] || strings.EqualFold(h, peer["address"].(string)) || row.PubKey == peer["public_key"] {
			continue
		}
		n++
		if rand.IntN(n) == 0 {
			chosen = RelayLocation{h, strings.ToLower(row.CountryCode), row.Location}
		}
	}
	if n == 0 {
		return Instance{}, "", errDynamicWG
	}
	return replaceWGPeer(base, chosen, chosen.Host+":"+strconv.Itoa(peer["port"].(int)), keys[chosen.Host], "")
}

// Windscribe's WgConfigs/init issues a device PSK. Keep it local, and
// require a known source peer. The anonymous list cannot establish paid access.
const windFreeWGURL = "https://assets.windscribe.com/serverlist/mob-v2/0/"

func windWGDynamic(ctx context.Context, c *http.Client, base Instance, peer map[string]any, skip map[string]bool) (Instance, string, error) {
	raw, e := providerPublicGET(ctx, c, windFreeWGURL+strconv.FormatInt(time.Now().Unix(), 10), 2<<20)
	if e != nil {
		return Instance{}, "", e
	}
	var list struct {
		Data []struct {
			Country string `json:"country_code"`
			Type    string `json:"loc_type"`
			Status  int
			Premium *int `json:"premium_only"`
			Groups  []struct {
				City     string
				Pro      *int
				Key      string `json:"wg_pubkey"`
				Endpoint string `json:"wg_endpoint"`
				Nodes    []struct{ IP3 string }
			}
		}
	}
	if json.Unmarshal(raw, &list) != nil {
		return Instance{}, "", errDynamicWG
	}
	known := false
	var chosen RelayLocation
	keys := map[string]string{}
	for _, region := range list.Data {
		if region.Type != "normal" || region.Status != 1 || len(region.Country) != 2 {
			continue
		}
		for _, g := range region.Groups {
			h := strings.ToLower(g.Endpoint)
			if !dnsName(h) || !strings.HasSuffix(h, "-wg.whiskergalaxy.com") || !nordWireGuardKey(g.Key) {
				continue
			}
			if g.Key == peer["public_key"] {
				known = true
				continue
			}
			if skip[h] || strings.EqualFold(h, peer["address"].(string)) || region.Premium == nil || *region.Premium != 0 || g.Pro == nil || *g.Pro != 0 || len(g.Nodes) == 0 || g.City == "" {
				continue
			}
			if _, ok := keys[h]; ok {
				return Instance{}, "", errDynamicWG
			}
			keys[h] = g.Key
			if rand.IntN(len(keys)) == 0 {
				chosen = RelayLocation{h, strings.ToLower(region.Country), g.City}
			}
		}
	}
	if !known || chosen.Host == "" {
		return Instance{}, "", errDynamicWG
	}
	return replaceWGPeer(base, chosen, chosen.Host+":"+strconv.Itoa(peer["port"].(int)), keys[chosen.Host], "")
}
