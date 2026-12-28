package localops

import (
	"crypto/tls"
	"crypto/x509"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/quic-go/quic-go/http3"
)

func TestOptionalHTTP3AndUA(t *testing.T) {
	p, ts := example()
	ranges := []string{"192.0.2.0/24"}
	render := func() string {
		t.Helper()
		s, e := Render(p, ts, ranges)
		if e != nil {
			t.Fatal(e)
		}
		return s
	}
	plain := render()
	if strings.Contains(plain, "quic") || strings.Contains(plain, "Alt-Svc") || strings.Contains(plain, "$http_user_agent") {
		t.Fatal("not opt-in")
	}
	r := &p.Sites[0].Routes[3]
	r.FilterUA = true
	for _, bad := range []string{"", "x,,y", "a|b", "foo.*", "$host", "bad\"; return 200; #", strings.Repeat("a,", 32) + "a", strings.Repeat("a", 49)} {
		r.BlockedUA = bad
		if _, e := Render(p, ts, ranges); e == nil {
			t.Fatalf("accepted %q", bad)
		}
	}
	r.BlockedUA = "bot, agent.1"
	r.PortPrefix = true
	p.Sites[0].HTTP3 = true
	s := render()
	if strings.Count(s, "$http_user_agent") != 2 || !strings.Contains(s, "agent[.]1") || strings.Contains(s, "[::]") {
		t.Fatal("wrong alias, literal or IPv6 handling")
	}
	p.Sites = append(p.Sites, Site{Domain: "second.example.org", Routes: []Route{{Target: "panel"}}})
	if strings.Count(render(), "http3 on;") != 1 {
		t.Fatal("site setting leaked")
	}
	p.Sites[1].HTTP3 = true
	p.IPv6 = true
	s = render()
	if strings.Count(s, "quic reuseport;") != 2 || strings.Count(s, "443 quic") != 4 || strings.Count(s, "http3 on;") != 2 {
		t.Fatal("listener options")
	}
}

func TestIsolatedQUIC(t *testing.T) {
	if os.Getenv("XUI_NGINX_OFFLINE_TEST") != "1" {
		t.Skip("testenv/local_ops_test.sh only")
	}
	if _, err := os.Stat("/.dockerenv"); err != nil {
		t.Fatal(err)
	}
	const first = "local.example.org"
	const second = "second.example.org"
	p := Policy{IPv6: true, Sites: []Site{
		{Domain: first, HTTP3: true, Routes: []Route{{Target: "panel", FilterUA: true, BlockedUA: "crawler,Agent.1"}}},
		{Domain: second, HTTP3: true, Routes: []Route{{Target: "panel"}}},
	}}
	ts := []Target{{ID: "panel", Path: "/", Port: 2053, Protocol: "panel"}}
	h := NewHost(t.TempDir())
	apply := func() {
		t.Helper()
		text, e := Render(p, ts, nil)
		if e != nil {
			t.Fatal(e)
		}
		st, e := h.Read()
		if e != nil {
			t.Fatal(e)
		}
		if e = h.replace(t.Context(), st, &Generation{Policy: p, Text: text}); e != nil {
			t.Fatal(e)
		}
	}
	apply()
	for _, domain := range []string{first, second} {
		_, cert := Cert(domain)
		roots := x509.NewCertPool()
		roots.AddCert(cert)
		cfg := &tls.Config{ServerName: domain, RootCAs: roots}
		udp := &http3.Transport{TLSClientConfig: cfg.Clone()}
		tcp := &http.Transport{TLSClientConfig: cfg.Clone()}
		for _, tr := range []http.RoundTripper{tcp, udp} {
			for _, ua := range []string{"Reader", "Test-CRAWLER/2", "Agent.1", "AgentX1"} {
				req, _ := http.NewRequest("GET", "https://127.0.0.1/", nil)
				req.Host = domain
				req.Header.Set("User-Agent", ua)
				resp, e := (&http.Client{Transport: tr, Timeout: 5 * time.Second}).Do(req)
				if e != nil {
					t.Fatal(e)
				}
				resp.Body.Close()
				want := 200
				if domain == first && (ua == "Test-CRAWLER/2" || ua == "Agent.1") {
					want = 403
				}
				if resp.StatusCode != want || !strings.Contains(resp.Header.Get("Alt-Svc"), "h3=") || (tr == udp && resp.ProtoMajor != 3) {
					t.Fatalf("%s %s %s: %d %v", domain, resp.Proto, ua, resp.StatusCode, resp.Header)
				}
			}
		}
		udp.Close()
		tcp.CloseIdleConnections()
	}
	p.Sites[0].HTTP3 = false
	p.Sites[0].Routes[0].FilterUA = false
	apply()
	_, cert := Cert(first)
	roots := x509.NewCertPool()
	roots.AddCert(cert)
	tcp := &http.Transport{TLSClientConfig: &tls.Config{ServerName: first, RootCAs: roots}}
	defer tcp.CloseIdleConnections()
	req, _ := http.NewRequest("GET", "https://127.0.0.1/", nil)
	req.Host = first
	req.Header.Set("User-Agent", "Test-CRAWLER/2")
	resp, e := tcp.RoundTrip(req)
	if e != nil {
		t.Fatal(e)
	}
	resp.Body.Close()
	if resp.StatusCode != 200 || resp.Header.Get("Alt-Svc") != "" {
		t.Fatal("disabled options still active")
	}
	st, e := h.Read()
	if e != nil {
		t.Fatal(e)
	}
	if e = h.replace(t.Context(), st, &Generation{}); e != nil {
		t.Fatal(e)
	}
}
