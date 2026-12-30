package localops

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"filippo.io/age"
)

func example() (Policy, []Target) {
	return Policy{Sites: []Site{{Domain: "local.example.org", Routes: []Route{{Target: "panel"}, {Target: "ws"}, {Target: "rpc"}, {Target: "sub", CDN: true, Countries: []string{"DE", "NL"}}, {Target: "upload"}, {Target: "upgrade"}}}}}, []Target{
		{ID: "panel", Path: "/", Port: 2053, Protocol: "panel"},
		{ID: "ws", Path: "/ws", Port: 2053, Protocol: "ws"},
		{ID: "rpc", Path: "/rpc/", Port: 2053, Protocol: "grpc"},
		{ID: "sub", Path: "/sub/", Port: 2053, Protocol: "subscription"},
		{ID: "upload", Path: "/upload", Port: 2053, Protocol: "xhttp"},
		{ID: "upgrade", Path: "/upgrade", Port: 2053, Protocol: "httpupgrade"},
	}
}
func TestRender(t *testing.T) {
	p, ts := example()
	ranges := []string{"192.0.2.0/24", "2001:db8::/32"}
	s, e := Render(p, ts, ranges)
	if e != nil {
		t.Fatal(e)
	}
	for _, piece := range []string{"grpc_pass grpc://127.0.0.1:2053", "$realip_remote_addr", "^(DE|NL)$", "proxy_pass http://127.0.0.1:2053", "$ssl_server_name"} {
		if !strings.Contains(s, piece) {
			t.Fatal(piece)
		}
	}
	if _, e = Render(p, ts, nil); e == nil {
		t.Fatal("missing ranges")
	}
	for _, bad := range []string{"localhost", "bad;include", "*.example.org", "127.0.0.1", "bad\n.example.org", "x..com"} {
		if ValidHost(bad) {
			t.Fatal(bad)
		}
	}
	for _, bad := range []string{"/$port", "/../", "//x", "/a;return", "/.well-known/a"} {
		if ValidPath(bad) {
			t.Fatal(bad)
		}
	}
	for _, bad := range []string{"0.0.0.0/0", "10.0.0.0/8", "", "192.0.2.0/24;"} {
		if _, e = ParseRanges(bad, false); e == nil {
			t.Fatal(bad)
		}
	}
	ts[0].Path = ts[1].Path
	if _, e = Render(p, ts, ranges); e == nil {
		t.Fatal("path conflict")
	}
}
func TestLocalRefreshAndRollback(t *testing.T) {
	h := NewHost(t.TempDir())
	h.Config = filepath.Join(h.Root, "test.conf")
	h.Run = func(context.Context, string, ...string) error { return nil }
	h.Probe = func(string) error { return nil }
	p, _ := example()
	g := &Generation{Policy: p, Text: Header + "# safe"}
	if e := h.replace(t.Context(), State{}, g); e != nil {
		t.Fatal(e)
	}
	st, _ := h.Read()
	h.Probe = func(string) error { return errors.New("bad probe") }
	if e := h.replace(t.Context(), st, &Generation{Policy: p, Text: Header + "# bad"}); e == nil {
		t.Fatal("unhealthy reload")
	}
	if s, _ := h.loadFile(); s != g.Text {
		t.Fatal("rollback")
	}
	if e := os.WriteFile(h.Config, []byte("existing site"), 0600); e != nil {
		t.Fatal(e)
	}
	if e := h.Rollback(t.Context(), st); e == nil {
		t.Fatal("foreign file")
	}
}
func TestScheduledBackup(t *testing.T) {
	h := NewHost(t.TempDir())
	dir := filepath.Join(h.Root, "cores", "data", "demo")
	os.MkdirAll(dir, 0700)
	os.WriteFile(filepath.Join(dir, "value"), []byte("core secret"), 0600)
	os.Symlink("/etc/passwd", filepath.Join(dir, "ignore"))
	os.WriteFile(filepath.Join(h.Root, "cores", "connection.json"), []byte("{}"), 0600)
	snapshot := func() ([]byte, error) { return []byte("SQLite snapshot"), nil }
	cmd := Command{Action: "schedule", Confirm: true, Backup: BackupPlan{IncludeCores: true, Keep: 2, HourUTC: 2, Enabled: true}}
	if _, e := h.BackupAction(cmd, snapshot); e == nil {
		t.Fatal("plaintext accepted without consent")
	}
	key, e := age.GenerateX25519Identity()
	if e != nil {
		t.Fatal(e)
	}
	cmd.Backup.Encrypted = true
	cmd.Backup.Recipient = key.Recipient().String()
	if _, e = h.BackupAction(cmd, snapshot); e != nil {
		t.Fatal(e)
	}
	now := time.Date(2026, 1, 1, 2, 0, 0, 0, time.UTC)
	for _, n := range []int{0, 0, 1, 2} {
		if e = h.BackupTick(now.AddDate(0, 0, n), snapshot); e != nil {
			t.Fatal(e)
		}
	}
	v, e := h.View(nil)
	if e != nil || len(v.Files) != 2 {
		t.Fatal(e)
	}
	f, e := OpenBackup(h.Root, v.Files[0].Name, false)
	if e != nil {
		t.Fatal(e)
	}
	defer f.Close()
	plain, e := age.Decrypt(f, key)
	if e != nil {
		t.Fatal(e)
	}
	z, e := gzip.NewReader(plain)
	if e != nil {
		t.Fatal(e)
	}
	tr := tar.NewReader(z)
	got := map[string]string{}
	for {
		hdr, e := tr.Next()
		if e == io.EOF {
			break
		}
		if e != nil {
			t.Fatal(e)
		}
		b, e := io.ReadAll(tr)
		if e != nil {
			t.Fatal(e)
		}
		got[hdr.Name] = string(b)
	}
	if got["x-ui.db"] != "SQLite snapshot" || got["cores/data/demo/value"] != "core secret" || got["cores/connection.json"] != "{}" || len(got) != 4 {
		t.Fatal("wrong contents")
	}
	cmd.Action = "backup"
	cmd.Backup.Encrypted = false
	cmd.Backup.Recipient = ""
	cmd.AcceptRisk = true
	file, e := h.BackupAction(cmd, snapshot)
	if e != nil {
		t.Fatal(e)
	}
	if _, e := OpenBackup(h.Root, file, false); e == nil {
		t.Fatal("download without warning")
	}
	if _, e := OpenBackup(h.Root, "../instances.json", true); e == nil {
		t.Fatal("traversal")
	}
}
