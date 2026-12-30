package coremgr

import (
	"context"

	"fmt"
	"net/http"
	"os"
	"strings"
	"testing"
)

func TestCatalogNordSOCKS(t *testing.T) {
	i := Instance{Kind: VPN, Port: 14601, Options: map[string]string{"provider": "nord", "method": "socks5", "profile": fmt.Sprintf(`{"server":"nl.socks.nordhold.net:1080","username":"fixture","password":%q}`, vpnTestSecret())}}
	body := "nl.socks.nordhold.net bad.socks.nordhold.net.evil.org <div>se.socks.nordhold.net</div>"
	c := &http.Client{Transport: transferStub(func(r *http.Request) (*http.Response, error) {
		if r.URL.String() != nordSOCKSDirectory || r.Header.Get("Authorization") != "" || r.Body != nil {
			t.Fatal("unexpected catalog request")
		}
		return testArchive(body).RoundTrip(r)
	})}
	next, id, e := buildExit(t.Context(), c, i, nil)
	if e != nil || id != "se.socks.nordhold.net" || !dynamicSupported(i) || !strings.Contains(i.Options["profile"], "nl.socks") {
		t.Fatal("selection", e)
	}
	if _, _, e = buildExit(t.Context(), c, i, map[string]bool{id: true}); e == nil {
		t.Fatal("failed exit reused")
	}
	if path := os.Getenv("NORD_SOCKS_CATALOG"); path != "" {
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		body = string(data)
		if _, _, e = buildExit(t.Context(), c, i, nil); e != nil {
			t.Fatal(e)
		}
	}
	i.Options["profile"] = strings.Replace(i.Options["profile"], "nl.socks.nordhold.net", "example.org", 1)
	if dynamicSupported(i) {
		t.Fatal("foreign credentials accepted")
	}
	checkTorGuardProfile(t, next)
}
func TestCatalogSubscription(t *testing.T) {
	oldLinks, oldFeed, oldResolve := ProviderLinks, ProviderFeed, ResolveProviderPeer
	defer func() { ProviderLinks, ProviderFeed, ResolveProviderPeer = oldLinks, oldFeed, oldResolve }()
	ProviderLinks = func(string) (string, error) {
		return `[{"type":"trojan","server":"example.org","server_port":443,"tls":{"enabled":true},"transport":{"type":"ws"}}]`, nil
	}
	ProviderFeed = func(source, label string) ([]string, string, error) {
		return nil, "trojan://fixture@example.org:443\ntrojan://fixture2@example.org:443", nil
	}
	ResolveProviderPeer = func(context.Context, string) (string, error) { return "192.0.2.1", nil }
	i := Instance{Kind: VPN, Port: 14602, Options: map[string]string{"provider": "custom", "method": "v2ray", "profile": "trojan://fixture@example.org:443"}}
	if dynamicSupported(i) {
		t.Fatal("single link")
	}
	i.Options["extra"] = "https://example.org/private"
	if !dynamicSupported(i) {
		t.Fatal("feed unavailable")
	}
	next, id, e := buildExit(t.Context(), nil, i, nil)
	if e != nil || strings.Contains(id, "fixture") || next.Options["extra"] != "" || i.Options["extra"] == "" {
		t.Fatal("feed disclosure or mutation")
	}
	b, _, e := providerConfig(next, false)
	if e != nil || !strings.Contains(b, `"server":"192.0.2.1"`) || !strings.Contains(b, `"Host":"example.org"`) || !strings.Contains(b, `"server_name":"example.org"`) {
		t.Fatal("DNS pinning", e)
	}

	_, second, e := buildExit(t.Context(), nil, i, map[string]bool{id: true})
	if e != nil || second == id {
		t.Fatal("skip")
	}
	for _, s := range []string{"http://example.org", "https://user@example.org", "https://example.org/#secret"} {
		i.Options["extra"] = s
		if dynamicSupported(i) {
			t.Fatal("invalid feed")
		}
	}
}

func TestCatalogMultiRemote(t *testing.T) {
	raw, _ := providerTestOVPN(t, "udp", 11946)
	raw = strings.Replace(raw, "remote 127.0.0.1", "remote 127.0.0.1 11947\nremote 127.0.0.1", 1)
	for _, p := range []string{"express", "custom"} {
		i := Instance{Kind: VPN, Port: 14602, Options: map[string]string{"provider": p, "method": "openvpn", "profile": raw}}
		if !dynamicSupported(i) {
			t.Fatal("no remote selection")
		}
		x, id, e := buildExit(t.Context(), nil, i, map[string]bool{"OpenVPN #2": true})
		if e != nil || id != "OpenVPN #1" {
			t.Fatal(e)
		}
		data, _, e := providerConfig(x, false)
		if e != nil || !strings.Contains(data, `"server_port":11947`) || strings.Contains(data, `"server_port":11946`) || !strings.Contains(data, `"server_name":"vpn.example.org"`) {
			t.Fatal("remote override or cert", e)
		}
		checkTorGuardProfile(t, x)
	}
}
