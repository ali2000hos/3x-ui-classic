package localops

import (
	"context"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// A restored backup has the state but not the Nginx file: applying must rebuild it,
// while a file somebody else wrote is still refused.
func TestApplyAfterLostNginxFile(t *testing.T) {
	h := NewHost(t.TempDir())
	h.Config = filepath.Join(h.Root, "test.conf")
	h.Probe = func(string) error { return nil }
	h.Run = func(context.Context, string, ...string) error { return nil }
	p, targets := example()
	ranges := []string{"192.0.2.0/24", "2001:db8::/32"}
	text, err := Render(p, targets, ranges)
	if err != nil {
		t.Fatal(err)
	}
	g := &Generation{Text: text, Policy: p, Ranges: ranges}
	if err = h.replace(t.Context(), State{}, g); err != nil {
		t.Fatal(err)
	}
	for _, lose := range []bool{true, false} {
		if lose {
			err = os.Remove(h.Config)
		} else {
			err = os.WriteFile(h.Config, []byte(Header+"# somebody else"), 0600)
		}
		if err != nil {
			t.Fatal(err)
		}
		st, err := h.Read()
		if err != nil {
			t.Fatal(err)
		}
		if err = h.replace(t.Context(), st, g); (err == nil) != lose {
			t.Fatalf("lost=%v: %v", lose, err)
		}
	}
}

// A config applied by an older build is brought up to date by itself, once, and the
// admin's rollback point is kept.
func TestMaintenanceUpgradesOlderConfig(t *testing.T) {
	t.Setenv("XUI_MANAGE_NGINX", "true")
	h := NewHost(t.TempDir())
	h.Config = filepath.Join(h.Root, "test.conf")
	h.Probe = func(string) error { return nil }
	h.Run = func(context.Context, string, ...string) error { return nil }
	p, targets := example()
	for i := range targets {
		targets[i].TLS = true
	}
	ranges := []string{"192.0.2.0/24", "2001:db8::/32"}
	text, err := Render(p, targets, ranges)
	if err != nil {
		t.Fatal(err)
	}
	old := rendererOnly.ReplaceAllString(text, "")
	if old == text {
		t.Fatal("fixture has nothing to upgrade")
	}
	if err = h.replace(t.Context(), State{Ranges: ranges}, &Generation{Text: old, Policy: p, Ranges: ranges}); err != nil {
		t.Fatal(err)
	}
	before, _ := h.Read()
	if err = h.Maintenance(t.Context(), targets, http.DefaultClient, time.Now()); err != nil {
		t.Fatal(err)
	}
	st, err := h.Read()
	if err != nil || st.Active.Text != text || st.Previous.Text != before.Previous.Text {
		t.Fatal("not upgraded, or rollback point lost", err)
	}
}
