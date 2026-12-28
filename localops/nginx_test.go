package localops

import (
	"context"
	"crypto/tls"
	"errors"
	"net/http"
	"os"
	"strings"
	"testing"
)

func TestIsolatedNginx(t *testing.T) {
	if os.Getenv("XUI_NGINX_OFFLINE_TEST") != "1" {
		t.Skip("testenv/local_ops_test.sh only")
	}
	if _, e := os.Stat("/.dockerenv"); e != nil {
		t.Fatal("requires disposable container")
	}
	p, ts := example()
	p.Sites = append(p.Sites, Site{Domain: "second.example.org", Routes: []Route{{Target: "panel"}}})
	p.IPv6 = true
	h := NewHost(t.TempDir())
	st := State{Ranges: []string{"192.0.2.0/24", "2001:db8::/32"}}
	if e := saveJSON(h.path(), st); e != nil {
		t.Fatal(e)
	}
	mock := h
	issued := false
	mock.Run = func(ctx context.Context, exe string, args ...string) error {
		if exe != "/usr/bin/certbot" {
			return h.Run(ctx, exe, args...)
		}
		if !strings.Contains(strings.Join(args, " "), "--webroot -w "+ChallengeRoot) {
			t.Fatal(args)
		}
		issued = true
		return errors.New("ACME unavailable")
	}
	if err := mock.Issue(t.Context(), st, "local.example.org", "test@example.org", true); err == nil || !issued {
		t.Fatal(err)
	}
	if f, err := h.loadFile(); err != nil || f != "" {
		t.Fatal("temporary site left behind", err)
	}
	cmd := Command{Action: "preview", Policy: p}
	v, e := h.Sites(t.Context(), cmd, ts, nil)
	if e != nil {
		t.Fatal(e)
	}
	cmd.Action = "apply"
	cmd.Confirm = true
	cmd.Token = v.(Preview).Token
	if _, e = h.Sites(t.Context(), cmd, ts, nil); e != nil {
		t.Fatal(e)
	}
	if _, e = h.Sites(t.Context(), cmd, ts, nil); e == nil {
		t.Fatal("stale confirmation")
	}
	for _, q := range []struct {
		path   string
		status int
	}{{"/", 200}, {"/sub/test", 403}} {
		tr := &http.Transport{TLSClientConfig: &tls.Config{ServerName: "local.example.org", InsecureSkipVerify: true}} // isolated fixture with a self-signed leaf
		req, _ := http.NewRequest("GET", "https://127.0.0.1"+q.path, nil)
		req.Host = "local.example.org"
		req.Header.Set("CF-IPCountry", "DE")
		req.Header.Set("CF-Connecting-IP", "203.0.113.1")
		r, e := tr.RoundTrip(req)
		if e != nil {
			t.Fatal(e)
		}
		r.Body.Close()
		tr.CloseIdleConnections()
		if r.StatusCode != q.status {
			t.Fatalf("%s: %d", q.path, r.StatusCode)
		}
	}
	st, _ = h.Read()
	if e = h.replace(t.Context(), st, &Generation{Policy: p, Text: Header + "invalid_config;"}); e == nil || !strings.Contains(e.Error(), "restored") {
		t.Fatal(e)
	}
	if e = h.check(st.Active); e != nil {
		t.Fatal(e)
	}
	if e = h.Rollback(t.Context(), st); e != nil {
		t.Fatal(e)
	}
}
