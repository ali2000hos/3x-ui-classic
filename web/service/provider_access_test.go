package service

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mhsanaei/3x-ui/v2/coremgr"
	"github.com/mhsanaei/3x-ui/v2/internal/util/wireguard"
)

type accessTransport func(*http.Request) (*http.Response, error)

func (f accessTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestProviderAccess(t *testing.T) {
	dir := t.TempDir()
	m, err := coremgr.New(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	_, key, err := wireguard.GenerateWireguardKeypair()
	if err != nil {
		t.Fatal(err)
	}
	registered, removed := 0, 0
	client := &http.Client{Transport: accessTransport(func(r *http.Request) (*http.Response, error) {
		code, body := 200, ""
		switch r.Method + " " + r.URL.Path {
		case "GET /app/v1/relays":
			body = fmt.Sprintf(`{"wireguard":{"ipv4_gateway":"10.64.0.1","port_ranges":[[33565,51820]],"relays":[{"hostname":"se-sto-wg-001","location":"se-sto","active":true,"ipv4_addr_in":"192.0.2.1","public_key":%q,"features":{"lwo":{}}}]}}`, key)
		case "POST /auth/v1/token":
			body = `{"access_token":"transient-auth"}`
		case "POST /accounts/v1/devices":
			registered++
			var d map[string]any
			if json.NewDecoder(r.Body).Decode(&d) != nil {
				t.Fatal("registration body")
			}
			code = 201
			body = fmt.Sprintf(`{"id":"498eeabc-8aba-4dcf-bd7f-4fa5160a27c2","pubkey":%q,"ipv4_address":"10.65.0.2/32","ipv6_address":"fc00::2/128"}`, d["pubkey"])
		case "DELETE /accounts/v1/devices/498eeabc-8aba-4dcf-bd7f-4fa5160a27c2":
			removed++
			code = 204
		default:
			t.Fatal("unexpected provider request")
		}
		return &http.Response{StatusCode: code, Body: io.NopCloser(strings.NewReader(body))}, nil
	})}
	cmd := CoreCommand{Action: "providerRelays", Instance: coremgr.Instance{Name: "auth24", Kind: coremgr.VPN, Version: "1.14.12", Options: map[string]string{"provider": "mullvad", "method": "lwo"}}}
	run := func() (string, error) { return cmd.provision(t.Context(), m, client) }
	if _, err = run(); err == nil {
		t.Fatal("missing confirmation")
	}
	cmd.Confirm = true
	data, err := run()
	if err != nil || !strings.Contains(data, "se-sto-wg-001") || strings.Contains(data, key) {
		t.Fatal("bad catalog", err)
	}
	cmd.Action = "providerCreate"
	cmd.Access = &ProviderAccess{Relay: "se-sto-wg-001:33770", Secret: strings.Repeat("0", 16)}
	if _, err = run(); err == nil || registered != 0 {
		t.Fatal("registration before install")
	}
	if os.Getenv("SB_RELEASE") == "" {
		t.Skip("official archive required for lifecycle checks")
	}
	if err = m.Install(t.Context(), coremgr.VPN, "1.14.12", &http.Client{Transport: singArchive{}}, false); err != nil {
		t.Fatal(err)
	}
	if data, err = run(); err != nil || data != "" || registered != 1 || removed != 0 {
		t.Fatal("create", err)
	}
	saved, err := os.ReadFile(filepath.Join(dir, "instances.json"))
	if err != nil || strings.Contains(string(saved), cmd.Access.Secret) || strings.Contains(string(saved), "transient-auth") || strings.Contains(string(saved), ":33770") || strings.Contains(string(saved), "PrivateKey") {
		t.Fatal("persistence")
	}
	if _, err = run(); err == nil || registered != 1 {
		t.Fatal("duplicate device")
	}
	cmd.Instance.Name = "second"
	cmd.Instance.Port = m.Snapshot().Instances[0].Port
	if _, err = run(); err == nil || registered != 1 {
		t.Fatal("port conflict registered device")
	}
	cmd.Instance.Port = 0
	if err = os.Rename(filepath.Join(dir, "instances.json"), filepath.Join(dir, "backup")); err != nil {
		t.Fatal(err)
	}
	if err = os.Mkdir(filepath.Join(dir, "instances.json"), 0700); err != nil {
		t.Fatal(err)
	}
	if _, err = run(); err == nil || registered != 2 || removed != 1 {
		t.Fatal("rollback after persistence error", err)
	}
}

func TestProviderCatalogHTTP2(t *testing.T) {
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	server.EnableHTTP2 = true
	server.StartTLS()
	defer server.Close()
	client := providerClient()
	transport := client.Transport.(publicRoundTripper).base.(*http.Transport)
	transport.TLSClientConfig = server.Client().Transport.(*http.Transport).TLSClientConfig.Clone()
	transport.TLSClientConfig.ServerName = "example.com"
	transport.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, server.Listener.Addr().String())
	}
	if _, err := client.Get("https://127.0.0.1/"); err == nil {
		t.Fatal("provider client accepted loopback")
	}
	resp, err := client.Get("https://93.184.216.34/")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.ProtoMajor != 2 || resp.StatusCode != http.StatusNoContent {
		t.Fatalf("unexpected catalog response %s %d", resp.Proto, resp.StatusCode)
	}
}

func TestProviderPublicLocations(t *testing.T) {
	client := &http.Client{Transport: accessTransport(func(r *http.Request) (*http.Response, error) {
		if r.Method != "GET" || r.Body != nil || len(r.Header) != 0 || r.URL.RawQuery != "" {
			t.Fatal("non-public request")
		}
		var body string
		switch r.URL.Host {
		case "www.expressvpn.com":
			body = `<tr class="single-cluster" data-server-location="Paris"></tr>`
		case "raw.githubusercontent.com":
			body = `svr:value("nl.torguard.com", "Netherlands")`
		default:
			t.Fatal("unexpected target")
		}
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(body))}, nil
	})}
	cmd := CoreCommand{Action: "providerRelays", Confirm: true, Instance: coremgr.Instance{Kind: coremgr.VPN, Options: map[string]string{"provider": "express", "method": "openvpn"}}}
	run := func() string {
		out, err := cmd.provision(t.Context(), nil, client)
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	if run() != `["Paris"]` {
		t.Fatal("locations")
	}
	cmd.Instance.Options["provider"] = "torguard"
	if run() != `["nl.torguard.com_tcp.ovpn","nl.torguard.com_udp.ovpn"]` {
		t.Fatal("legacy IDs")
	}
	cmd.Format = "locations"
	if !strings.Contains(run(), `"Label":"Netherlands · UDP"`) {
		t.Fatal("location metadata")
	}
	cmd.Instance.Options["extra"] = "private"
	if _, err := cmd.provision(t.Context(), nil, client); err == nil {
		t.Fatal("accepted credentials in catalog")
	}
}

func TestDynamicSubscriptionOptIn(t *testing.T) {
	if os.Getenv("SB_RELEASE") == "" {
		t.Skip("requires sing-box archive")
	}
	dir := t.TempDir()
	m, e := coremgr.New(dir)
	if e != nil {
		t.Fatal(e)
	}
	defer m.Close()
	if e = m.Install(t.Context(), coremgr.VPN, "1.14.12", &http.Client{Transport: singArchive{}}, false); e != nil {
		t.Fatal(e)
	}
	old, links := coremgr.ProviderFeed, coremgr.ProviderLinks
	defer func() { coremgr.ProviderFeed, coremgr.ProviderLinks = old, links }()
	coremgr.ProviderLinks = func(string) (string, error) {
		return `[{"type":"socks","server":"example.org","server_port":1080}]`, nil
	}
	coremgr.ProviderFeed = func(string, string) ([]string, string, error) { return nil, "trojan://fixture@example.org:443", nil }
	for _, on := range []bool{false, true} {
		name := fmt.Sprintf("feed%v", on)
		cmd := CoreCommand{Action: "providerCreate", Confirm: true, Access: &ProviderAccess{Secret: "https://example.org/token-private", RefreshSubscription: on}, Instance: coremgr.Instance{Name: name, Kind: coremgr.VPN, Version: "1.14.12", Options: map[string]string{"provider": "custom", "method": "v2ray"}}}
		if _, e = cmd.provision(t.Context(), m, nil); e != nil {
			t.Fatal(e)
		}
		for _, s := range m.Snapshot().Instances {
			if s.Name == name && (s.DynamicVPN != on || s.Options["extra"] != "" || s.Options["profile"] != "") {
				t.Fatal("feed consent/redaction")
			}
		}
	}
	b, e := os.ReadFile(filepath.Join(dir, "instances.json"))
	if e != nil || strings.Contains(string(b), "token-private") || strings.Contains(string(b), "trojan://") {
		t.Fatal("unprotected source")
	}
}
