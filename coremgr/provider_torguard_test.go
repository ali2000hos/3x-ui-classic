package coremgr

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mhsanaei/3x-ui/v2/internal/util/wireguard"
)

func tgTestInstance(method string) Instance {
	return Instance{Kind: VPN, Port: 23456, Options: map[string]string{"provider": "torguard", "method": method, "extra": fmt.Sprintf(`{"username":"fixture","password":%q}`, vpnTestSecret())}}
}

const tgTestCatalog = `svr:value("nl.torguard.com", "Netherlands")`

func TestTorGuardCatalog(t *testing.T) {
	raw := tgTestCatalog + "\n" + tgTestCatalog + `
svr:value("uk.man.torguard.com", "Manchester")
svr:value("br2.torguard.com", "Brazil 2")
svr:value("unrelated.org", "outside domain")
svr:value("a@b.torguard.com", "userinfo")
svr:value("nl.torguard.com.example.org", "invalid suffix")
svr:value("example.torguard.com:433", "port")
-- svr:value("nl-new.torguard.com", "comment")
`
	c := &http.Client{Transport: testArchive(raw)}
	rows, err := ListTorGuardRelays(t.Context(), c, "wireguard")
	if err != nil || len(rows) != 3 || rows[0] != "br2.torguard.com" || rows[1] != "nl.torguard.com" || rows[2] != "uk.man.torguard.com" {
		t.Fatal(rows, err)
	}
	rows, err = ListTorGuardRelays(t.Context(), c, "openvpn")
	if err != nil || len(rows) != 6 || rows[2] != "nl.torguard.com_tcp.ovpn" || rows[3] != "nl.torguard.com_udp.ovpn" {
		t.Fatal(rows, err)
	}
	if _, err = ListTorGuardRelays(t.Context(), c, "other"); err == nil {
		t.Fatal("unrecognized method")
	}
	c.Transport = testArchive("unexpected format")
	if _, err = ListTorGuardRelays(t.Context(), c, "openvpn"); err == nil {
		t.Fatal("empty catalog accepted")
	}
}

func TestTorGuardLocations(t *testing.T) {
	c := &http.Client{Transport: testArchive(tgTestCatalog + `
svr:value("nl.torguard.com", "duplicate")
svr:value("uk.man.torguard.com", "UK Manchester")
svr:value("us-slc.torguard.com", "<bad label>")
`)}
	for _, method := range []string{"wireguard", "openvpn"} {
		locations, err := ListTorGuardLocations(t.Context(), c, method)
		if err != nil {
			t.Fatal(err)
		}
		hosts, err := ListTorGuardRelays(t.Context(), c, method)
		if err != nil || len(hosts) != len(locations) {
			t.Fatal(hosts, err)
		}
		for n, location := range locations {
			if location.Host != hosts[n] || strings.Contains(location.Label, "<") {
				t.Fatal(location)
			}
		}
		if method == "wireguard" {
			if len(locations) != 3 || locations[0].Label != "Netherlands" || locations[2].Label != "us-slc.torguard.com" {
				t.Fatal(locations)
			}
		} else if len(locations) != 6 || locations[2].Label != "UK Manchester · TCP" || locations[3].Label != "UK Manchester · UDP" {
			t.Fatal(locations)
		}
	}
}

func TestTorGuardSetup(t *testing.T) {
	i := tgTestInstance("wireguard")
	const host = "nl.torguard.com"
	_, public, err := wireguard.GenerateWireguardKeypair()
	if err != nil {
		t.Fatal(err)
	}
	hits := 0
	code := 200
	next := "198.51.100.10"
	var sent string
	client := &http.Client{Transport: transferStub(func(r *http.Request) (*http.Response, error) {
		if r.URL.String() == tgWGCatalog {
			if r.Header.Get("Authorization") != "" || r.Body != nil {
				t.Fatal("credentials in catalog request")
			}
			return testArchive(tgTestCatalog).RoundTrip(r)
		}
		hits++
		user, pw, ok := r.BasicAuth()
		sent = r.URL.Query().Get("public-key")
		if !ok || user != "fixture" || pw == "" || r.URL.Scheme != "https" || r.URL.Host != host+":1443" || r.URL.Path != "/api/v1/setup" || r.Method != "GET" || r.Body != nil || len(sent) != 44 || len(r.URL.Query()) != 1 {
			t.Fatal("unexpected service request")
		}
		body := fmt.Sprintf(`{"server_public_key":%q,"client_ipv4":"10.2.3.4/32","vpn_server_address":%q,"vpn_server_port":"51820"}`, public, next)
		return &http.Response{StatusCode: code, Header: http.Header{"Location": []string{"https://example.test/"}}, Body: io.NopCloser(strings.NewReader(body))}, nil
	})}
	for _, name := range []string{"", "localhost", "de.torguard.com", "nl.torguard.com.example.test", "admin@nl.torguard.com", "uk.torguard.com:9999", host + "_tcp.ovpn"} {
		if _, err := ProvisionTorGuard(t.Context(), client, i, name); err == nil {
			t.Fatal("accepted invalid server")
		}
	}
	if hits != 0 {
		t.Fatal("unexpected credential transmission")
	}
	created, err := ProvisionTorGuard(t.Context(), client, i, host)
	if err != nil {
		t.Fatal(err)
	}
	if created.Options["extra"] != "" || i.Options["extra"] == "" || i.Options["profile"] != "" {
		t.Fatal("credentials retained or caller mutated")
	}
	ep, _, err := providerWireGuard(created.Options["profile"])
	if err != nil {
		t.Fatal(err)
	}
	got, err := wireguard.PublicKeyFromPrivate(ep["private_key"].(string))
	if err != nil || got != sent {
		t.Fatal("registration key mismatch")
	}
	for status, reason := range map[int]string{302: "rejected", 401: "VPN username", 403: "access", 429: "rate limit", 500: "rejected"} {
		code = status
		if _, err := ProvisionTorGuard(t.Context(), client, i, host); err == nil || !strings.Contains(err.Error(), reason) || strings.Contains(err.Error(), "fixture") {
			t.Fatal("incorrect or unsafe failure message", status, err)
		}
	}
	if hits != 6 {
		t.Fatal("followed redirect")
	}
	code = 200
	for _, next = range []string{"localhost", "127.0.0.1", "10.0.0.1", "100.64.0.1", "0.1.2.3", "240.0.0.1", "invalid\n"} {
		if _, err := ProvisionTorGuard(t.Context(), client, i, host); err == nil {
			t.Fatal("unsafe endpoint")
		}
	}
	tampered := &http.Client{Transport: transferStub(func(r *http.Request) (*http.Response, error) {
		if r.URL.String() == tgOVCatalog {
			return testArchive(tgTestCatalog).RoundTrip(r)
		}
		return testArchive("modified").RoundTrip(r)
	})}
	if _, err := ProvisionTorGuard(t.Context(), tampered, tgTestInstance("openvpn"), host+"_tcp.ovpn"); err == nil {
		t.Fatal("changed public CA accepted")
	}
	if os.Getenv("SING_BOX_BINARY") != "" {
		checkTorGuardProfile(t, created)
	}
}

func checkTorGuardProfile(t *testing.T, i Instance) {
	t.Helper()
	data, _, err := providerConfig(i, false)
	var cfg map[string]any
	if err != nil || json.Unmarshal([]byte(data), &cfg) != nil {
		t.Fatal("generated config", err)
	}
	providerTestCore(t, "check", cfg)
}
func tgTestClient(t *testing.T) *http.Client {
	dir := os.Getenv("TORGUARD_MATERIALS")
	catalog := os.Getenv("TORGUARD_CATALOG")
	if dir == "" || catalog == "" {
		t.Skip("set TORGUARD_MATERIALS to the pinned public OpenVPN directory and TORGUARD_CATALOG to the directory containing tgopenvpn.lua and tgwireguard2.lua")
	}
	client := &http.Client{Transport: transferStub(func(r *http.Request) (*http.Response, error) {
		if r.URL.String() == tgWGCatalog || r.URL.String() == tgOVCatalog {
			name := "tgopenvpn.lua"
			if r.URL.String() == tgWGCatalog {
				name = "tgwireguard2.lua"
			}
			if r.Header.Get("Authorization") != "" || r.Body != nil {
				t.Fatal("credentials in public request")
			}
			body, err := os.Open(filepath.Join(catalog, name))
			if err != nil {
				return nil, err
			}
			return &http.Response{StatusCode: 200, Body: body}, nil
		}
		name := strings.TrimPrefix(r.URL.String(), tgMaterials)
		if (name != "ca.crt" && name != "ta.key") || r.Header.Get("Authorization") != "" || r.Body != nil {
			t.Fatal("unexpected public download")
		}
		body, err := os.Open(filepath.Join(dir, name))
		if err != nil {
			return nil, err
		}
		return &http.Response{StatusCode: http.StatusOK, Body: body}, nil
	})}
	return client
}
func TestTorGuardOpenVPN(t *testing.T) {
	client := tgTestClient(t)
	names, err := ListTorGuardRelays(t.Context(), client, "openvpn")
	if err != nil || len(names) < 2 {
		t.Fatal("OpenVPN catalog", err)
	}
	wg, err := ListTorGuardRelays(t.Context(), client, "wireguard")
	if err != nil || len(wg) == 0 {
		t.Fatal("WireGuard catalog", err)
	}
	t.Log("verified WG hosts", len(wg))
	for n, name := range names {
		created, err := ProvisionTorGuard(t.Context(), client, tgTestInstance("openvpn"), name)
		if err != nil {
			t.Fatal(name, err)
		}
		if n < 2 {
			checkTorGuardProfile(t, created)
		}
	}
	t.Log("verified catalog profiles", len(names))
}
