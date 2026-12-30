package coremgr

import (
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"strings"
	"testing"

	"github.com/mhsanaei/3x-ui/v2/internal/util/wireguard"
)

func TestSurfDynamic(t *testing.T) {
	private, current, _ := wireguard.GenerateWireguardKeypair()
	_, key, _ := wireguard.GenerateWireguardKeypair()
	profile := fmt.Sprintf("[Interface]\nPrivateKey=%s\nAddress=10.14.0.2/16\nDNS=162.252.172.57\n[Peer]\nPublicKey = %s\nEndpoint = 192.0.2.1:51820\nAllowedIPs=0.0.0.0/0", private, current)
	base := Instance{Name: "surf", Port: 18081, Kind: VPN, Options: map[string]string{"provider": "surfshark", "method": "wireguard", "profile": profile}}
	if !surfDynamicSupported(base) {
		t.Fatal("valid source rejected")
	}
	for k, v := range map[string]string{"provider": "windscribe", "method": "openvpn", "revoked": "yes", "profile": profile + "\nPresharedKey=" + key} {
		old := base.Options[k]
		base.Options[k] = v
		if surfDynamicSupported(base) {
			t.Fatal("accepted", k)
		}
		base.Options[k] = old
	}
	const host = "de-fra.prod.surfshark.com"
	catalog := fmt.Sprintf(`[
 {"type":"generic","countryCode":"DE","location":"Frankfurt","connectionName":%q,"pubKey":%q},
 {"type":"generic","countryCode":"DE","location":"Berlin","connectionName":"de-ber.prod.surfshark.com","pubKey":%q},
 {"type":"generic","countryCode":"DE","location":"Berlin","connectionName":"notprod.surfshark.com","pubKey":%q},
 {"type":"dedicated","countryCode":"DE","location":"Berlin","connectionName":"invalid.prod.surfshark.com","pubKey":%q}]`, host, key, current, key, key)
	client := &http.Client{Transport: transferStub(func(r *http.Request) (*http.Response, error) {
		if r.Method != "GET" || r.URL.String() != surfWGCatalog || len(r.Header) != 0 || r.Body != nil {
			t.Fatal("unexpected catalog request")
		}
		return testArchive(catalog).RoundTrip(r)
	})}
	i, id, e := surfDynamic(t.Context(), client, base, nil)
	if e != nil || id != host || base.Options["profile"] != profile || i.Options["profile"] != strings.Replace(strings.Replace(profile, "192.0.2.1:", host+":", 1), current, key, 1) {
		t.Fatal("peer selection or source mutation", e)
	}
	if _, _, e = surfDynamic(t.Context(), client, base, map[string]bool{host: true}); e == nil {
		t.Fatal("reused failed peer or untrusted endpoint")
	}
	checkTorGuardProfile(t, i)
	if path := os.Getenv("SURF_WG_CATALOG"); path != "" {
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		catalog = string(data)
		selected, first, err := surfDynamic(t.Context(), client, base, nil)
		if err != nil {
			t.Fatal(err)
		}
		checkTorGuardProfile(t, selected)
		if _, next, err := surfDynamic(t.Context(), client, base, map[string]bool{first: true}); err != nil || first == next {
			t.Fatal("live catalog rotation failed", err)
		}
	}
}

func TestWindDynamic(t *testing.T) {
	private, current, _ := wireguard.GenerateWireguardKeypair()
	_, key, _ := wireguard.GenerateWireguardKeypair()
	psk, _, _ := wireguard.GenerateWireguardKeypair()
	profile := fmt.Sprintf("[Interface]\nPrivateKey=%s\nAddress=10.14.0.2/16\nDNS=10.255.255.1\n[Peer]\nPublicKey = %s\nPresharedKey=%s\nEndpoint = 192.0.2.1:443\nAllowedIPs=0.0.0.0/0", private, current, psk)
	base := Instance{Name: "wind", Port: 18081, Kind: VPN, Options: map[string]string{"provider": "windscribe", "method": "wireguard", "profile": profile}}
	if !surfDynamicSupported(base) {
		t.Fatal("valid source rejected")
	}
	const host = "atl-156-wg.whiskergalaxy.com"
	catalog := fmt.Sprintf(`{"data":[{"loc_type":"normal","status":1,"premium_only":0,"country_code":"US","groups":[
 {"city":"Example","pro":1,"wg_endpoint":"abc-1-wg.whiskergalaxy.com","wg_pubkey":%q},
 {"city":"Atlanta","pro":0,"wg_endpoint":%q,"wg_pubkey":%q,"nodes":[{}]},
 {"city":"Seattle","pro":1,"wg_endpoint":"abc-2-wg.whiskergalaxy.com","wg_pubkey":%q,"nodes":[{}]}]}]}`, current, host, key, private)
	client := &http.Client{Transport: transferStub(func(r *http.Request) (*http.Response, error) {
		if r.Method != "GET" || !strings.HasPrefix(r.URL.String(), windFreeWGURL) || len(r.Header) != 0 || r.Body != nil {
			t.Fatal("unexpected catalog request")
		}
		return testArchive(catalog).RoundTrip(r)
	})}
	i, id, e := surfDynamic(t.Context(), client, base, nil)
	if e != nil || id != host || base.Options["profile"] != profile || i.Options["profile"] != strings.Replace(strings.Replace(profile, "192.0.2.1:", host+":", 1), current, key, 1) {
		t.Fatal("peer selection or source mutation", e)
	}
	if _, _, e = surfDynamic(t.Context(), client, base, map[string]bool{host: true}); e == nil {
		t.Fatal("reused failed or paid peer")
	}
	catalog = strings.Replace(catalog, current, private, 1)
	if _, _, e = surfDynamic(t.Context(), client, base, nil); e == nil {
		t.Fatal("unknown source")
	}
	checkTorGuardProfile(t, i)
	if path := os.Getenv("WIND_WG_CATALOG"); path != "" {
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		var fixture struct {
			Data []struct {
				Groups []struct {
					Key string `json:"wg_pubkey"`
				}
			}
		}
		if json.Unmarshal(data, &fixture) != nil || len(fixture.Data) == 0 || len(fixture.Data[0].Groups) == 0 {
			t.Fatal("empty fixture")
		}
		base.Options["profile"] = strings.Replace(profile, current, fixture.Data[0].Groups[0].Key, 1)
		catalog = string(data)
		selected, first, err := surfDynamic(t.Context(), client, base, nil)
		if err != nil {
			t.Fatal(err)
		}
		checkTorGuardProfile(t, selected)
		if _, next, err := surfDynamic(t.Context(), client, base, map[string]bool{first: true}); err != nil || first == next {
			t.Fatal("catalog rotation failed", err)
		}
	}
}
