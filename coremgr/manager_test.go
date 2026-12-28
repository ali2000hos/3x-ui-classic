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
