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
)

func nordFixture() Instance {
	return Instance{Kind: VPN, Port: 22553, Options: map[string]string{"provider": "nord", "method": "openvpn", "extra": fmt.Sprintf(`{"username":"fixture","password":%q}`, vpnTestSecret())}}
}

func TestNordProvision(t *testing.T) {
	i := nordFixture()
	profile, _ := providerTestOVPN(t, "udp", 11946)
	profile = strings.Split(profile, "<cert>")[0] + "auth-user-pass\ncomp-lzo no\ntun-mtu-extra 32\nping-timer-rem\n"
	profile = strings.NewReplacer("127.0.0.1", "192.0.2.1", "proto udp4", "proto udp", "vpn.example.org name", "CN=de1387.nordvpn.com").Replace(profile)
	var calls int
	c := &http.Client{Transport: transferStub(func(r *http.Request) (*http.Response, error) {
		calls++
		if r.Method != "GET" || r.Body != nil || len(r.Header) > 0 {
			t.Fatal("unexpected data sent to provider")
		}
		response := profile
		switch r.URL.Host {
		case "api.nordvpn.com":
			response = `[{"hostname":"de1387.nordvpn.com","status":"online"}]`
		case "downloads.nordcdn.com":
			if r.URL.Path != "/configs/files/ovpn_udp/servers/de1387.nordvpn.com.udp.ovpn" {
				t.Fatal("unexpected profile path")
			}
		default:
			t.Fatal("unexpected origin")
		}
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(response))}, nil
	})}
	for _, relay := range []string{"", "auto", "de1387.nordvpn.com/udp"} {
		result, err := ProvisionNord(t.Context(), c, i, relay)
		if err != nil || result.Options["profile"] == "" || i.Options["profile"] != "" {
			t.Fatal("provision", err)
		}
		ep, err := providerEndpoint("openvpn", result.Options["profile"], result.Options["extra"])
		if err != nil || ep["compression_lzo"] != "no" || ep["allow_compression"] != "no" || ep["username"] != "fixture" {
			t.Fatal("unexpected auth or compression", err)
		}
	}
	if calls != 5 {
		t.Fatal("unexpected number of requests", calls)
	}
	for _, relay := range []string{"example.org", "https://de1387.nordvpn.com", "us1.nordvpn.com@localhost", "de1387.nordvpn.com/udp?redirect", "de1387.nordvpn.com/../tcp"} {
		if _, err := ProvisionNord(t.Context(), c, i, relay); err == nil || calls != 5 {
			t.Fatal("expected invalid relay")
		}
	}
	for _, bad := range []string{profile + "up bad\n", strings.Replace(profile, "192.0.2.1", "127.0.0.1", 1), strings.Replace(profile, "de1387", "de999", 1), strings.Replace(profile, "proto udp", "proto tcp", 1), strings.Repeat("x", 128<<10+1)} {
		if result, err := ProvisionNord(t.Context(), &http.Client{Transport: testArchive(bad)}, i, "de1387.nordvpn.com"); err == nil || result.Options != nil {
			t.Fatal("expected rejection")
		}
	}
}

func TestNordCDN(t *testing.T) {
	path := os.Getenv("NORD24")
	if path == "" {
		t.Skip("set NORD24 to offline de1387 UDP/TCP fixtures")
	}
	for _, network := range []string{"udp", "tcp"} {
		raw, err := os.ReadFile(filepath.Join(path, "nord-"+network+".ovpn"))
		if err != nil {
			t.Fatal(err)
		}
		i, err := ProvisionNord(t.Context(), &http.Client{Transport: testArchive(raw)}, nordFixture(), "de1387.nordvpn.com/"+network)
		if err != nil {
			t.Fatal(network, err)
		}
		data, _, err := providerConfig(i, false)
		var cfg map[string]any
		if err != nil || json.Unmarshal([]byte(data), &cfg) != nil {
			t.Fatal("invalid NordVPN profile", err)
		}
		providerTestCore(t, "check", cfg)
	}
}

func TestProtonProvision(t *testing.T) {
	i := nordFixture()
	i.Options["provider"] = "proton"
	calls := 0
	c := &http.Client{Transport: transferStub(func(r *http.Request) (*http.Response, error) {
		calls++
		if !strings.HasPrefix(r.URL.String(), protonSource) || r.Method != "GET" || r.Body != nil || len(r.Header) > 0 {
			t.Fatal("unexpected data sent to material source")
		}
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader("untrusted"))}, nil
	})}
	for _, relay := range []string{"localhost", "127.0.0.1", "169.254.169.254", "10.1.1.1", "100.65.1.1", "192.0.2.1/udp/tcp", "192.0.2.1\nup bad", "192.0.2.1/", "192.0.2.1@", "192.0.2.1@host.invalid", "192.0.2.1@x.protonvpn.net.evil.example", "192.0.2.1@node.\n.protonvpn.net"} {
		if _, err := ProvisionProton(t.Context(), c, i, relay); err == nil || calls != 0 {
			t.Fatal("unexpected request")
		}
	}
	if result, err := ProvisionProton(t.Context(), c, i, "192.0.2.1"); err == nil || result.Options != nil || calls != 1 {
		t.Fatal("accepted untrusted CA material")
	}
}

func TestProtonMaterials(t *testing.T) {
	path := os.Getenv("PROTON24")
	if path == "" {
		t.Skip("set PROTON24 to offline pinned constants.py and openvpn.py fixtures")
	}
	c := &http.Client{Transport: transferStub(func(r *http.Request) (*http.Response, error) {
		if !strings.HasPrefix(r.URL.String(), protonSource) || r.Method != "GET" || r.Body != nil || len(r.Header) > 0 {
			t.Fatal("unexpected data sent to material source")
		}
		data, err := os.ReadFile(filepath.Join(path, filepath.Base(r.URL.Path)))
		if err != nil {
			t.Fatal(err)
		}
		return testArchive(data).RoundTrip(r)
	})}
	i := nordFixture()
	i.Options["provider"] = "proton"
	for net, port := range map[string]int{"udp": 1194, "tcp": 443} {
		relay := "192.0.2.1"
		if net == "tcp" {
			relay += "@node-is-01.protonvpn.net"
		}
		result, err := ProvisionProton(t.Context(), c, i, relay+"/"+net)
		if err != nil {
			t.Fatal(err)
		}
		ep, err := providerEndpoint("openvpn", result.Options["profile"], result.Options["extra"])
		if err != nil || ep["server_port"] != port || ep["network"] != net || ep["username"] != "fixture" {
			t.Fatal("profile mismatch", err)
		}
		tls := ep["tls"].(map[string]any)
		if net == "tcp" && (tls["server_name"] != "node-is-01.protonvpn.net" || tls["server_name_type"] != "name") {
			t.Fatal("missing relay identity")
		}
		if tls["remote_certificate_tls"] != "server" || tls["certificate"] == nil || tls["control_wrap"] == nil {
			t.Fatal("missing CA or control verification")
		}
		data, _, err := providerConfig(result, false)
		var cfg map[string]any
		if err != nil || json.Unmarshal([]byte(data), &cfg) != nil {
			t.Fatal("invalid Proton configuration", err)
		}
		providerTestCore(t, "check", cfg)
	}
}

func TestNordRelays(t *testing.T) {
	const input = `[
 {"hostname":"nl1.nordvpn.com","status":"online","technologies":[{"identifier":"openvpn_udp","pivot":{"status":"online"}},{"identifier":"openvpn_tcp","pivot":{"status":"offline"}}]},
 {"hostname":"nl1.nordvpn.com","status":"online","technologies":[{"identifier":"openvpn_udp","pivot":{"status":"online"}}]},
 {"hostname":"de2.nordvpn.com","status":"online","technologies":[{"identifier":"openvpn_tcp","pivot":{"status":"online"}}]},
 {"hostname":"fr3.nordvpn.com","status":"offline","technologies":[{"identifier":"openvpn_tcp","pivot":{"status":"online"}}]},
 {"hostname":"fr4.nordvpn.com","status":"online","technologies":[{"identifier":"openvpn_dedicated_udp","pivot":{"status":"online"}}]},
 {"hostname":"de1.nordvpn.com.invalid","status":"online","technologies":[{"identifier":"openvpn_udp","pivot":{"status":"online"}}]}
 ]`
	c := &http.Client{Transport: transferStub(func(r *http.Request) (*http.Response, error) {
		if r.URL.String() != nordCatalog || r.Method != "GET" || r.Body != nil || len(r.Header) > 0 {
			t.Fatal("unexpected server list request")
		}
		return testArchive(input).RoundTrip(r)
	})}
	list, err := ListNordRelays(t.Context(), c)
	if err != nil || strings.Join(list, ",") != "de2.nordvpn.com/tcp,nl1.nordvpn.com/udp" {
		t.Fatal(list, err)
	}
	for _, invalid := range []string{"[]", "not JSON", "{}"} {
		if _, err = ListNordRelays(t.Context(), &http.Client{Transport: testArchive(invalid)}); err == nil {
			t.Fatal("accepted invalid server list")
		}
	}
}

func TestNordCatalogFixture(t *testing.T) {
	path := os.Getenv("NORD24")
	if path == "" {
		t.Skip("set NORD24 to offline official catalog")
	}
	raw, err := os.ReadFile(filepath.Join(path, "nord-servers.json"))
	if err != nil {
		t.Fatal(err)
	}
	list, err := ListNordRelays(t.Context(), &http.Client{Transport: testArchive(raw)})
	if err != nil || len(list) == 0 {
		t.Fatal(err)
	}
	t.Log("compatible online NordVPN transport choices", len(list))
	i := nordFixture()
	for _, relay := range list {
		host, network, err := serviceRelay(i, "nord", relay)
		if err != nil || !nordRelay.MatchString(host) || relay != host+"/"+network {
			t.Fatal("unsupported NordVPN relay")
		}
	}
}

func TestProtonDirectory(t *testing.T) {
	raw := `{"version":4,"servers":[
 {"vpn":"openvpn","hostname":"DE-2.protonvpn.net","tcp":true,"udp":true,"ips":["127.0.0.1","10.0.0.4","192.0.2.3","192.0.2.3"]},
 {"vpn":"openvpn","hostname":"wrongprotonvpn.net","tcp":true,"ips":["192.0.2.5"]},
 {"vpn":"openvpn","hostname":"fr.protonvpn.net/udp","tcp":true,"ips":["192.0.2.6"]},
 {"vpn":"wireguard","hostname":"fr.protonvpn.net","udp":true,"ips":["192.0.2.7"]}
 ]}`
	c := &http.Client{Transport: transferStub(func(r *http.Request) (*http.Response, error) {
		if r.URL.Host != "raw.githubusercontent.com" || r.URL.RawQuery != "" || r.Body != nil || len(r.Header) != 0 {
			t.Fatal("unexpected data sent to Gluetun")
		}
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(raw))}, nil
	})}
	list, err := ListProtonRelays(t.Context(), c)
	if err != nil || strings.Join(list, ",") != "192.0.2.3@de-2.protonvpn.net/tcp,192.0.2.3@de-2.protonvpn.net/udp" {
		t.Fatal(list, err)
	}
	raw = strings.Replace(raw, "version\":4", "version\":5", 1)
	if _, err = ListProtonRelays(t.Context(), c); err == nil {
		t.Fatal("unreviewed schema accepted")
	}
}
