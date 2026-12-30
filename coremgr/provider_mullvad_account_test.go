package coremgr

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"testing"

	"github.com/mhsanaei/3x-ui/v2/internal/util/wireguard"
)

// No external requests or accounts. Simulate only the official API response
// fields used by the adapter, including a relay advertising LWO v2 alone.
func TestMullvadAccount(t *testing.T) {
	_, peer, e := wireguard.GenerateWireguardKeypair()
	if e != nil {
		t.Fatal(e)
	}
	relayList := fmt.Sprintf(`{"wireguard":{"ipv4_gateway":"10.64.0.1","port_ranges":[[33565,51820]],"shadowsocks_port_ranges":[[51900,51949]],"relays":[
 {"hostname":"se-sto-wg-001","location":"se-sto","active":true,"ipv4_addr_in":"192.0.2.1","public_key":%q,"features":{"lwo":{},"quic":{"token":"opaque","domain":"vpn.example","addr_in":["192.0.2.8"]}}},
 {"hostname":"se-got-wg-002","location":"se-got","active":true,"ipv4_addr_in":"192.0.2.2","public_key":%q,"features":{"lwo_v2":{}}},
 {"hostname":"deleted","location":"se-sto","active":false,"ipv4_addr_in":"192.0.2.3","public_key":%q},
 {"hostname":"invalid","location":"se-sto","active":true,"ipv4_addr_in":"127.0.0.1","public_key":%q}]}}`, peer, peer, peer, peer)
	const id = "498eeabc-8aba-4dcf-bd7f-4fa5160a27c2"
	number := strings.Repeat("0", 16)
	var mode, pub string
	auth, created, removed := 0, 0, 0
	client := &http.Client{Transport: transferStub(func(req *http.Request) (*http.Response, error) {
		if req.URL.Scheme != "https" || req.URL.Host != "api.mullvad.net" || req.URL.RawQuery != "" {
			t.Fatal("unexpected target")
		}
		header := req.Header.Get("Authorization")
		if strings.HasPrefix(req.URL.Path, "/accounts/") != (header == "Bearer transient") {
			t.Fatal("authorization scope")
		}
		body := ""
		code := 200
		h := make(http.Header)
		switch req.Method + " " + req.URL.Path {
		case "GET /app/v1/relays":
			body = relayList
		case "POST /auth/v1/token":
			auth++
			var obj map[string]string
			if json.NewDecoder(req.Body).Decode(&obj) != nil || len(obj) != 1 || obj["account_number"] != number {
				t.Fatal("incorrect auth request")
			}
			body = `{"access_token":"transient"}`
			if mode == "redirect" {
				code = 307
				h.Set("Location", "https://other.invalid/")
			}
			if mode == "denied" {
				code = 403
				body = number
			}
		case "POST /accounts/v1/devices":
			var obj map[string]any
			if json.NewDecoder(req.Body).Decode(&obj) != nil || len(obj) != 2 || obj["hijack_dns"] != false {
				t.Fatal("unexpected registration")
			}
			pub = obj["pubkey"].(string)
			if mode == "full" {
				code = 400
				body = `{"code":"MAX_DEVICES_REACHED"}`
				break
			}
			created++
			code = 201
			address := "10.65.0.2/32"
			if mode == "invalid" {
				address = "invalid"
			}
			if mode == "wrong-device" {
				pub = peer
			}
			body = fmt.Sprintf(`{"id":%q,"pubkey":%q,"ipv4_address":%q,"ipv6_address":"fc00::2/128"}`, id, pub, address)
		case "DELETE /accounts/v1/devices/" + id:
			removed++
			code = 204
		default:
			t.Fatal("unexpected request")
		}
		return &http.Response{StatusCode: code, Header: h, Body: io.NopCloser(strings.NewReader(body))}, nil
	})}
	list, e := ListMullvadRelays(t.Context(), client)
	if e != nil || len(list) != 2 || len(list[0].Methods) != 6 || len(list[1].Methods) != 5 || list[1].extra["lwo"] != `{"version":2}` || list[0].extra["lwo"] != "" {
		t.Fatal("unexpected relay list", e)
	}
	out, _ := json.Marshal(list)
	if strings.Contains(string(out), "opaque") || strings.Contains(string(out), peer) {
		t.Fatal("relay metadata exposed private fields")
	}
	i := Instance{Kind: VPN, Name: "fixture", Options: map[string]string{"provider": "mullvad", "country": "SE", "city": "sto"}}
	for _, method := range list[0].Methods {
		i.Options["method"] = method
		target := list[0].Host
		if method == "lwo" {
			if _, _, e := ProvisionMullvad(t.Context(), client, i, number, target+":1"); e == nil {
				t.Fatal("invalid port")
			}
			target += ":33770"
		}
		next, rollback, err := ProvisionMullvad(t.Context(), client, i, strings.Repeat("0000 ", 4), target)
		if err != nil {
			t.Fatal(method, err)
		}
		if next.Options["country"] != "se" || next.Options["city"] != "sto" || i.Options["profile"] != "" {
			t.Fatal("invalid location or caller mutation")
		}
		profile := next.Options["profile"]
		if method == "lwo" && !strings.Contains(profile, ":33770") {
			t.Fatal("LWO port ignored")
		}
		if !strings.Contains(profile, peer) || !strings.Contains(profile, "10.65.0.2/32, fc00::2/128") {
			t.Fatal("incorrect profile")
		}
		data, _ := json.Marshal(next)
		if strings.Contains(string(data), number) || strings.Contains(string(data), "transient") {
			t.Fatal("account persisted")
		}
		ep, _, e := providerWireGuard(profile)
		if e != nil {
			t.Fatal(e)
		}
		got, e := wireguard.PublicKeyFromPrivate(ep["private_key"].(string))
		if e != nil || got != pub {
			t.Fatal("generated key mismatch")
		}
		if rollback == nil || rollback() != nil || removed != created {
			t.Fatal("registration cleanup failed")
		}
	}
	if auth != 6 || created != 6 {
		t.Fatal("registration count")
	}
	for _, bad := range []string{"wrong", "too-short", "wrong-city", "wrong-relay", "bad-label", "bad-options", "legacy"} {
		broken := Instance{Name: i.Name, Kind: VPN, Options: map[string]string{"provider": "mullvad", "method": "lwo"}}
		account, host := number, list[0].Host
		switch bad {
		case "wrong":
			account = strings.Repeat("x", 16)
		case "too-short":
			account = "123"
		case "wrong-city":
			broken.Options["city"] = "mal"
		case "wrong-relay":
			host = "se-got-wg-999"
		case "bad-label":
			broken.Options["account"] = number
		case "bad-options":
			broken.Options["unknown"] = "1"
		case "legacy":
			broken.Options["profile"] = "private"
		}
		if _, _, e := ProvisionMullvad(t.Context(), client, broken, account, host); e == nil || auth != 6 {
			t.Fatal("accepted invalid request", bad)
		}
	}
	for _, reason := range []string{"redirect", "denied", "full", "invalid", "wrong-device"} {
		mode = reason
		if _, _, e := ProvisionMullvad(t.Context(), client, i, number, ""); e == nil || strings.Contains(e.Error(), number) {
			t.Fatal("unsafe error handling", reason)
		}
	}
	mode = ""
	i.Options["city"] = "got"
	i.Options["method"] = "lwo"
	next, rollback, err := ProvisionMullvad(t.Context(), client, i, number, list[1].Host)
	if err != nil || next.Options["extra"] != `{"version":2}` || rollback == nil || rollback() != nil {
		t.Fatal("v2-only relay provisioning", err)
	}
	if created != 9 || removed != 8 {
		t.Fatal("unexpected deletion", created, removed)
	}
}

func TestMullvadAccountFixture(t *testing.T) {
	file := os.Getenv("MULLVAD_RELAY_FIXTURE")
	if file == "" {
		t.Skip("optional official Android mock API relay fixture")
	}
	data, e := os.ReadFile(file)
	if e != nil {
		t.Fatal(e)
	}
	c := &http.Client{Transport: transferStub(func(*http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(string(data)))}, nil
	})}
	list, e := ListMullvadRelays(t.Context(), c)
	if e != nil || len(list) == 0 {
		t.Fatal(e)
	}
	counts := map[string]int{}
	private, _, err := wireguard.GenerateWireguardKeypair()
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range list {
		profile := r.profile(private, "10.64.0.2/32")
		for _, method := range r.Methods {
			i := Instance{Kind: VPN, Name: "fixture", Options: map[string]string{"provider": "mullvad", "country": r.Country, "city": r.City, "profile": profile, "method": method, "extra": r.extra[method]}}
			if _, _, e := providerConfig(i, false); e != nil {
				t.Fatal(method, e)
			}
			counts[method]++
		}
	}
	t.Logf("compatible active relays %d, supported methods %v", len(list), counts)
}
