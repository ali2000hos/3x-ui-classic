package localops

import (
	"crypto/tls"
	"crypto/x509"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestAssetPolicy(t *testing.T) {
	p, ts := example()
	p.Sites[0].LandingPage = true
	if _, e := Render(p, ts, []string{"192.0.2.0/24"}); e == nil {
		t.Fatal("root collision")
	}
	p.Sites[0].LandingPage = false
	p.Sites[0].Routes[1].BasicAuth = true
	if _, e := Render(p, ts, []string{"192.0.2.0/24"}); e == nil {
		t.Fatal("authentication on a non-panel route")
	}
	f := filepath.Join(t.TempDir(), "auth")
	if e := os.WriteFile(f, []byte("example"), 0600); e != nil {
		t.Fatal(e)
	}
	if e := checkAsset(f, true); e != nil {
		t.Fatal(e)
	}
	if e := os.Chmod(f, 0644); e != nil {
		t.Fatal(e)
	}
	if e := checkAsset(f, true); e == nil {
		t.Fatal("public password file")
	}
}

func TestIsolatedSiteAssets(t *testing.T) {
	if os.Getenv("XUI_NGINX_OFFLINE_TEST") != "1" {
		t.Skip("testenv/local_ops_test.sh only")
	}
	if _, err := os.Stat("/.dockerenv"); err != nil {
		t.Fatal(err)
	}
	const domain = "local.example.org"
	dir := landingRoot + domain
	if err := os.MkdirAll(dir, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dir+"/index.html", []byte("home fixture"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(authFile, []byte("test:disabled\n"), 0640); err != nil {
		t.Fatal(err)
	}
	p := Policy{Sites: []Site{{Domain: domain, LandingPage: true, Routes: []Route{{Target: "panel", BasicAuth: true}}}}}
	ts := []Target{{ID: "panel", Protocol: "panel", Path: "/admin/", Port: 2053}}
	text, err := Render(p, ts, nil)
	if err != nil {
		t.Fatal(err)
	}
	h := NewHost(t.TempDir())
	if err = h.replace(t.Context(), State{}, &Generation{Policy: p, Text: text}); err != nil {
		t.Fatal(err)
	}
	defer func() {
		st, err := h.Read()
		if err == nil {
			err = h.Rollback(t.Context(), st)
		}
		if err != nil {
			t.Error(err)
		}
	}()
	_, cert := Cert(domain)
	pool := x509.NewCertPool()
	pool.AddCert(cert)
	tr := &http.Transport{TLSClientConfig: &tls.Config{ServerName: domain, RootCAs: pool}}
	defer tr.CloseIdleConnections()
	for path, status := range map[string]int{"/": 200, "/index.html": 404, "/admin/": 401} {
		req, _ := http.NewRequest("GET", "https://127.0.0.1"+path, nil)
		req.Host = domain
		res, err := tr.RoundTrip(req)
		if err != nil {
			t.Fatal(err)
		}
		body, err := io.ReadAll(res.Body)
		res.Body.Close()
		if err != nil || res.StatusCode != status || path == "/" && !strings.Contains(string(body), "home fixture") {
			t.Errorf("%s status=%d err=%v", path, res.StatusCode, err)
		}
	}
}
