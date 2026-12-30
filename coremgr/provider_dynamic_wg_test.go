package coremgr

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"

	"github.com/mhsanaei/3x-ui/v2/internal/util/wireguard"
)

func TestDynamicWG(t *testing.T) {
	private, old, err := wireguard.GenerateWireguardKeypair()
	if err != nil {
		t.Fatal(err)
	}
	_, peer, err := wireguard.GenerateWireguardKeypair()
	if err != nil {
		t.Fatal(err)
	}
	profile := MullvadRelay{endpoint: "192.0.2.1:51820", gateway: "10.64.0.1", key: old}.profile(private, "10.65.0.2/32, fc00::2/128")
	mull := fmt.Sprintf(`{"wireguard":{"ipv4_gateway":"10.64.0.1","port_ranges":[[33565,51820]],"shadowsocks_port_ranges":[[51900,51949]],"relays":[
 {"hostname":"se-sto-wg-001","location":"se-sto","active":true,"ipv4_addr_in":"192.0.2.1","public_key":%q,"features":{"lwo":{}}},
 {"hostname":"se-got-wg-002","location":"se-got","active":true,"ipv4_addr_in":"192.0.2.2","public_key":%q,"features":{"lwo_v2":{},"quic":{"token":"opaque","domain":"vpn.example","addr_in":["192.0.2.8"]}}},
 {"hostname":"deleted","location":"se-sto","active":false,"ipv4_addr_in":"192.0.2.3","public_key":%q},
 {"hostname":"invalid","location":"se-sto","active":true,"ipv4_addr_in":"127.0.0.1","public_key":%q}]}}`, old, peer, peer, peer)
	nord := fmt.Sprintf(`[{"hostname":"de1.nordvpn.com","status":"online","station":"192.0.2.2","locations":[{"country":{"code":"DE","city":{"dns_name":"frankfurt"}}}],"technologies":[{"identifier":"wireguard_udp","pivot":{"status":"online"},"metadata":[{"name":"public_key","value":%q}]}]}]`, peer)
	for _, p := range []string{"mullvad", "nord"} {
		methods := []string{"wireguard"}
		target, body, want := "https://api.mullvad.net/app/v1/relays", mull, "se-got-wg-002"
		if p == "nord" {
			target, body, want = nordWireGuardCatalog, nord, "de1.nordvpn.com"
		} else {
			methods = append(methods, "lwo", "quic", "wg-socks", "udp2tcp", "shadowsocks")
		}
		for _, method := range methods {
			t.Run(p+"-"+method, func(t *testing.T) {
				client := &http.Client{Transport: transferStub(func(req *http.Request) (*http.Response, error) {
					if req.URL.String() != target || req.Method != "GET" || len(req.Header) != 0 || req.Body != nil {
						t.Fatal("unexpected authenticated request")
					}
					return testArchive(body).RoundTrip(req)
				})}
				base := Instance{Name: "fixture", Kind: VPN, Port: 18999, Options: map[string]string{"provider": p, "method": method, "profile": profile, "city": "sto", "extra": "stale"}}
				if !dynamicWGSupported(base) {
					t.Fatal("method missing")
				}
				next, id, err := dynamicWG(t.Context(), client, base, nil)
				if err != nil || id != want || base.Options["profile"] != profile || base.Options["city"] != "sto" || next.Options["city"] == "sto" || next.Options["extra"] == "stale" {
					t.Fatal("relay selection or mutation", err)
				}
				if method == "lwo" && next.Options["extra"] != `{"version":2}` {
					t.Fatal("wrong LWO version")
				}
				if next.Options["profile"] != strings.Replace(strings.Replace(profile, old, peer, 1), "192.0.2.1", "192.0.2.2", 1) {
					t.Fatal("device changed")
				}
				skip := map[string]bool{want: true}
				if p == "mullvad" && method != "quic" {
					_, fallback, err := dynamicWG(t.Context(), client, base, skip)
					if err != nil || fallback != "se-sto-wg-001" {
						t.Fatal("single active relay unavailable", err)
					}
					skip[fallback] = true
				}
				if _, _, err := dynamicWG(t.Context(), client, base, skip); err == nil {
					t.Fatal("reused failed relay")
				}
				base.Options["profile"] = profile + "PresharedKey = " + old + "\n"
				if dynamicWGSupported(base) {
					t.Fatal("accepted peer-specific PSK")
				}
				raw, _, err := providerConfig(next, false)
				var cfg map[string]any
				if err != nil || json.Unmarshal([]byte(raw), &cfg) != nil {
					t.Fatal("invalid configuration", err)
				}
				providerTestCore(t, "check", cfg)
			})
		}
	}
}
