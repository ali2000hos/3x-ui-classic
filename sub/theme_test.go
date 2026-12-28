package sub

import (
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

func TestRenderTheme(t *testing.T) {
	dir, outside := t.TempDir(), filepath.Join(t.TempDir(), "secret")
	write := func(path, text string) {
		t.Helper()
		if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	render := func(dir string) (string, error) {
		out, err := renderTheme(dir, nil, map[string]any{"sId": "<s>"})
		return string(out), err
	}
	write(outside, "secret")

	if _, err := render(dir); err == nil {
		t.Error("an empty folder has no template")
	}
	write(filepath.Join(dir, "index.html"), "index {{.sId}}")
	if out, err := render(dir); err != nil || out != "index &lt;s&gt;" {
		t.Errorf("index.html, escaped: %q %v", out, err)
	}
	sub := filepath.Join(dir, "sub.html")
	for _, broken := range []string{"{{", "{{.sId.Missing}}", `{{template "x"}}`} {
		write(sub, broken)
		if out, err := render(dir); err == nil || out != "" {
			t.Errorf("%s: %q %v", broken, out, err)
		}
	}
	os.Remove(sub)
	if err := os.Symlink(outside, sub); err != nil {
		t.Fatal(err)
	}
	if out, err := render(dir); err == nil || strings.Contains(out, "secret") {
		t.Errorf("a link out of the folder must be refused: %q %v", out, err)
	}
	os.Remove(sub)
	if err := syscall.Mkfifo(sub, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := render(dir); err == nil {
		t.Error("a FIFO must be refused without hanging")
	}
	os.Remove(sub)
	write(sub, strings.Repeat("a", maxThemeSize+1))
	if _, err := render(dir); err == nil {
		t.Error("an oversized template must be refused")
	}
	if _, err := render("relative"); err == nil {
		t.Error("relative folders are refused")
	}
}

func TestThemePage(t *testing.T) {
	testDB(t)
	dir := t.TempDir()
	engine := testEngine(SubOptions{ThemeDir: dir})
	page := func() string { return get(engine, "/sub/s?html=1").Body.String() }
	if !strings.Contains(page(), "subscription-data") {
		t.Error("no template: the built-in page")
	}
	if err := os.WriteFile(filepath.Join(dir, "sub.html"), []byte("mine {{.sId}} {{len .links}}"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := page(); got != "mine s 2" {
		t.Errorf("template: %q", got)
	}
}
