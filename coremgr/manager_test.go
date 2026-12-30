package coremgr

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"runtime"
	"strings"
	"testing"
	"time"
)

type testArchive []byte

func (a testArchive) RoundTrip(*http.Request) (*http.Response, error) {
	return &http.Response{StatusCode: 200, Body: io.NopCloser(bytes.NewReader(a))}, nil
}
func TestLifecycle(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip()
	}
	var buf bytes.Buffer
	g := gzip.NewWriter(&buf)
	w := tar.NewWriter(g)
	script := []byte("#!/bin/sh\nexec sleep 60\n")
	w.WriteHeader(&tar.Header{Name: "tool", Mode: 0755, Size: int64(len(script))})
	w.Write(script)
	w.Close()
	g.Close()
	r := Release{URL: "https://github.com/example/core", Version: "1", Files: map[string]string{"tool": "core"}, SHA256: fmt.Sprintf("%x", sha256.Sum256(buf.Bytes()))}
	r2 := r
	r2.Version = "2"
	Register(Driver{Kind: "fake", Fields: []Field{{Key: "key", Secret: true}}, Releases: []Release{r, r2}, Validate: func(Instance) error { return nil }, Proxy: func(Instance) bool { return true }, Prepare: func(i Instance, dir, bin string) (Launch, error) { return Launch{}, nil }})
	defer delete(drivers, "fake")
	root := t.TempDir()
	m, _ := New(root)
	defer m.Close()
	client := &http.Client{Transport: testArchive(buf.Bytes())}
	install := func(v string, remove bool) error { return m.Install(t.Context(), "fake", v, client, remove) }
	if install("latest", false) == nil {
		t.Fatal("unapproved release")
	}
	if e := m.Install(t.Context(), "fake", "1", &http.Client{Transport: testArchive("bad")}, false); e == nil {
		t.Fatal("unverified archive")
	}
	for _, v := range []string{"1", "2"} {
		if e := install(v, false); e != nil {
			t.Fatal(e)
		}
	}
	if e := os.WriteFile(m.bin("fake", "1")+"/core", []byte("broken"), 0700); e != nil {
		t.Fatal(e)
	}
	if verify(m.bin("fake", "1"), r) == nil {
		t.Fatal("corrupt binary accepted")
	}
	if e := install("1", false); e != nil {
		t.Fatal(e)
	}
	i := Instance{Name: "test", Kind: "fake", Version: "1", Options: map[string]string{"key": "private-value"}, AutoRestart: true}
	act := func(a string) {
		if _, e := m.Action(a, i); e != nil {
			t.Fatal(a, e)
		}
	}
	act("create")
	act("start")
	if !m.Snapshot().Instances[0].Running {
		t.Fatal("not running")
	}
	b, _ := json.Marshal(m.Snapshot())
	if strings.Contains(string(b), "private-value") {
		t.Fatal("secret leaked")
	}
	i.Version = "2"
	act("switch")
	if install("1", true) == nil || install("2", true) == nil {
		t.Fatal("uninstalled a needed version")
	}
	act("rollback")
	if m.Snapshot().Instances[0].Version != "1" {
		t.Fatal("rollback")
	}
	c := m.jobs[i.Name]
	c.cmd.Process.Kill()
	<-c.done
	m.Tick()
	c.retry = time.Now()
	m.Tick()
	if !c.alive() {
		t.Fatal("restart")
	}
	c.failures = maxStartFailures
	c.cmd.Process.Kill()
	<-c.done
	m.Tick()
	if st := m.Snapshot().Instances[0]; st.Running || st.Retry <= time.Now().Add(time.Minute).Unix() {
		t.Fatal("no slow retry", st.Retry)
	}
	m.Tick()
	if c.alive() {
		t.Fatal("retried early")
	}
	c.retry = time.Now()
	m.Tick()
	if !c.alive() {
		t.Fatal("never retried")
	}
	act("stop")
	m.Tick()
	if c.alive() {
		t.Fatal("manual stop")
	}
	n, e := New(root)
	if e != nil || n.instances["test"].Enabled {
		t.Fatal(e)
	}
	act("delete")
	if e := install("1", true); e != nil {
		t.Fatal(e)
	}
}

func TestDefaultTelegram(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip()
	}
	var buf bytes.Buffer
	g := gzip.NewWriter(&buf)
	w := tar.NewWriter(g)
	w.WriteHeader(&tar.Header{Name: "telemt", Mode: 0755, Size: 4})
	w.Write([]byte("core"))
	w.Close()
	g.Close()
	d := drivers["telemt"]
	defer func() { drivers["telemt"] = d }()
	fake := d
	fake.Releases = []Release{{Version: "9", URL: "https://github.com/example/core", Files: map[string]string{"telemt": "core"}, SHA256: fmt.Sprintf("%x", sha256.Sum256(buf.Bytes()))}}
	drivers["telemt"] = fake
	good := &http.Client{Transport: testArchive(buf.Bytes())}

	m, _ := New(t.TempDir())
	defer m.Close()
	if err := m.DefaultTelegram(t.Context(), &http.Client{Transport: testArchive("bad")}); err == nil || !m.TelegramUndecided() {
		t.Fatal("a failed download must leave the choice open", err)
	}
	if err := m.DefaultTelegram(t.Context(), good); err != nil || m.TelegramUndecided() {
		t.Fatal("not selected", err)
	}
	if path, err := m.TelegramBinary(); err != nil || path == "" {
		t.Fatal(path, err)
	}
	if err := m.SelectTelegram(""); err != nil {
		t.Fatal(err)
	}
	if err := m.DefaultTelegram(t.Context(), good); err != nil {
		t.Fatal(err)
	}
	if path, _ := m.TelegramBinary(); path != "" || m.TelegramUndecided() {
		t.Fatal("overruled the administrator")
	}
}

func TestTelegramPins(t *testing.T) {
	for _, arch := range []string{"arm64", "amd64"} {
		pins := telegramReleases("linux", arch)
		if len(pins) != 2 || len(pins[0].SHA256) != 64 || pins[0].SHA256 == pins[1].SHA256 {
			t.Fatal(arch)
		}
	}
	if len(telegramReleases("linux", "arm")) > 0 || len(telegramReleases("darwin", "arm64")) > 0 {
		t.Fatal("unsupported platform")
	}
	m, err := New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	if err = m.SelectTelegram("latest"); err == nil {
		t.Fatal("accepted unverified build")
	}
	if p, e := m.TelegramBinary(); p != "" || e != nil {
		t.Fatal("enabled by default")
	}
	if os.Getenv("TELEMT_TEST_BINARY") == "" {
		t.Skip("no local release fixtures")
	}
	for _, p := range []string{"/t/prev/", "/t/"} {
		file, e := os.ReadFile(p + "telemt-aarch64-linux-musl.tar.gz")
		if e != nil {
			t.Fatal(e)
		}
		v := "3.5.18"
		if p == "/t/prev/" {
			v = "3.5.17"
		}
		if e = m.Install(t.Context(), "telemt", v, &http.Client{Transport: testArchive(file)}, false); e != nil {
			t.Fatal(e)
		}
		if e = m.SelectTelegram(v); e != nil {
			t.Fatal(e)
		}
		if e = m.Install(t.Context(), "telemt", v, nil, true); e == nil {
			t.Fatal("removed active build")
		}
	}
	if e := m.SelectTelegram("3.5.17"); e != nil {
		t.Fatal(e)
	}
	path, e := m.TelegramBinary()
	if e != nil || !strings.Contains(path, "3.5.17") {
		t.Fatal("rollback failed")
	}
	if err = os.WriteFile(path, []byte("changed"), 0700); err != nil {
		t.Fatal(err)
	}
	if _, e = m.TelegramBinary(); e == nil {
		t.Fatal("accepted damaged binary")
	}
}
