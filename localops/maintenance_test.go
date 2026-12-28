package localops

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestCertbotProtectsSharedLineage(t *testing.T) {
	path := filepath.Join(t.TempDir(), "fullchain.pem")
	domain := "local.example.org"
	if err := checkLineage(path, domain); err != nil {
		t.Fatal(err)
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	for _, names := range [][]string{{domain}, {"unrelated.example.org"}, {domain, "other.example.org"}} {
		template := &x509.Certificate{SerialNumber: big.NewInt(1), DNSNames: names}
		der, err := x509.CreateCertificate(rand.Reader, template, template, pub, priv)
		if err != nil {
			t.Fatal(err)
		}
		if err = os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0600); err != nil {
			t.Fatal(err)
		}
		if (checkLineage(path, domain) == nil) != (len(names) == 1 && names[0] == domain) {
			t.Fatalf("incorrect certificate policy for %v", names)
		}
	}
}

func TestReloadPreservesConcurrentEdit(t *testing.T) {
	h := NewHost(t.TempDir())
	h.Config = filepath.Join(h.Root, "test.conf")
	const external = Header + "# external edit"
	h.Run = func(_ context.Context, _ string, args ...string) error {
		if args[0] == "-s" {
			if err := os.WriteFile(h.Config, []byte(external), 0600); err != nil {
				t.Fatal(err)
			}
			return errors.New("reload failed")
		}
		return nil
	}
	err := h.replace(t.Context(), State{}, &Generation{Text: Header + "# panel"})
	if err == nil || !strings.Contains(err.Error(), "rollback failed") {
		t.Fatal(err)
	}
	if err = h.unchanged(external); err != nil {
		t.Fatal(err)
	}
	if err = os.Remove(h.Config); err != nil {
		t.Fatal(err)
	}
	if err = os.Symlink(filepath.Join(h.Root, "missing"), h.Config); err != nil {
		t.Fatal(err)
	}
	if err = h.unchanged(""); err == nil {
		t.Fatal("dangling link accepted as absent config")
	}
}

type fixtureRanges struct{ calls int }

func (r *fixtureRanges) RoundTrip(req *http.Request) (*http.Response, error) {
	r.calls++
	var body string
	switch req.URL.String() {
	case "https://www.cloudflare.com/ips-v4":
		body = "203.0.113.0/24"
	case "https://www.cloudflare.com/ips-v6":
		body = "2001:db8::/32"
	default:
		return nil, errors.New("unexpected endpoint")
	}
	return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(body))}, nil
}

func TestMaintenanceIndependentJobsAndDrift(t *testing.T) {
	t.Setenv("XUI_MANAGE_NGINX", "true")
	h := NewHost(t.TempDir())
	h.Config = filepath.Join(h.Root, "test.conf")
	h.Probe = func(string) error { return nil }
	h.Run = func(context.Context, string, ...string) error { return nil }
	p, targets := example()
	p.Email = "test@example.org"
	p.RefreshCDN = true
	p.Sites[0].AutoRenew = true
	ranges := []string{"192.0.2.0/24", "2001:db8::/32"}
	rendered, err := Render(p, targets, ranges)
	if err != nil {
		t.Fatal(err)
	}
	if err = h.replace(t.Context(), State{Ranges: ranges}, &Generation{Text: rendered, Policy: p, Ranges: ranges}); err != nil {
		t.Fatal(err)
	}
	acmeErr := errors.New("renewal preflight failed")
	calls := 0
	h.Run = func(context.Context, string, ...string) error {
		calls++
		if calls == 1 {
			return acmeErr
		}
		return nil
	}
	fixture := &fixtureRanges{}
	client := &http.Client{Transport: fixture}
	now := time.Now().UTC()
	if err = h.Maintenance(t.Context(), targets, client, now); !errors.Is(err, acmeErr) {
		t.Fatal(err)
	}
	st, err := h.Read()
	if err != nil || st.Problem != acmeErr.Error() || !strings.Contains(st.Active.Text, "203.0.113.0/24") || st.Previous.Text != "" { // the admin's rollback point survives a range refresh
		t.Fatal("renewal failure suppressed or refresh skipped", err)
	}
	if err = h.Maintenance(t.Context(), targets, client, now); err != nil || fixture.calls != 2 {
		t.Fatal("maintenance did not run once per UTC day", err)
	}
	before := calls
	if err = os.WriteFile(h.Config, []byte(Header+"# manual change"), 0600); err != nil {
		t.Fatal(err)
	}
	if err = h.Maintenance(t.Context(), targets, client, now.AddDate(0, 0, 1)); err == nil || calls != before || fixture.calls != 2 {
		t.Fatal("maintenance ignored external change", err)
	}
}

// Simulate a signaled Nginx master that silently rejects a reload while old
// workers still return 200 on the same host with the correct TLS certificate.
func TestIsolatedStaleGeneration(t *testing.T) {
	if os.Getenv("XUI_NGINX_OFFLINE_TEST") != "1" {
		t.Skip("testenv/local_ops_test.sh only")
	}
	if _, err := os.Stat("/.dockerenv"); err != nil {
		t.Fatal("requires disposable container")
	}
	h := NewHost(t.TempDir())
	p, targets := example()
	ranges := []string{"192.0.2.0/24", "2001:db8::/32"}
	current, err := Render(p, targets, ranges)
	if err != nil {
		t.Fatal(err)
	}
	if err = h.replace(t.Context(), State{}, &Generation{Text: current, Policy: p, Ranges: ranges}); err != nil {
		t.Fatal(err)
	}
	st, err := h.Read()
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := h.Rollback(context.Background(), st); err != nil {
			t.Error(err)
		}
	}()
	targets[1].Path = "/revised"
	next, err := Render(p, targets, ranges)
	if err != nil {
		t.Fatal(err)
	}
	stale := h
	skip := true
	stale.Run = func(ctx context.Context, exe string, args ...string) error {
		if skip && args[0] == "-s" {
			skip = false
			return nil
		}
		return h.Run(ctx, exe, args...)
	}
	if err = stale.replace(t.Context(), st, &Generation{Text: next, Policy: p, Ranges: ranges}); err == nil || !strings.Contains(err.Error(), "previous configuration restored") {
		t.Fatalf("stale worker considered healthy: %v", err)
	}
	if err = h.unchanged(current); err != nil {
		t.Fatal(err)
	}
}
