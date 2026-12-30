package coremgr

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"maps"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestMaintenancePersistsIntent(t *testing.T) {
	m, cfg := connectionFixture(t)
	defer m.Close()
	c, e := NewConnectionManager(m, nil)
	if e != nil || c.Configure(cfg) != nil {
		t.Fatal("relay fixture", e)
	}
	if m.SetMaintenance("nonexistent", true) == nil {
		t.Fatal("unknown target")
	}
	for _, kind := range []string{"xray", "tuic", "all"} {
		if e = m.SetMaintenance(kind, true); e != nil {
			t.Fatal(e)
		}
	}
	if c.listener != nil || !c.state.Config.Enabled || c.state.Active != "" {
		t.Fatal("relay remained active or lost requested state")
	}
	if _, e = m.Action("start", Instance{Name: "main"}); e == nil || !strings.Contains(e.Error(), "maintenance") {
		t.Fatal("start while paused", e)
	}
	delete(m.Snapshot().Maintenance, "xray")
	n, e := New(m.root)
	if e != nil {
		t.Fatal(e)
	}
	defer n.Close()
	if !n.Maintenance(SingBox) || n.SetMaintenance("all", false) != nil || n.Maintenance(SingBox) || !n.Maintenance("xray") || !n.Maintenance("tuic") {
		t.Fatal("global flag overwrote independent intent")
	}
	if e = m.SetMaintenance("all", false); e != nil || c.listener == nil || c.state.Active != cfg.Preferred {
		t.Fatal("resume", e)
	}
}

func singFixture(t *testing.T) Instance {
	t.Helper()
	l1, l2 := connectionListener(t), connectionListener(t)
	defer l1.Close()
	defer l2.Close()
	p := l1.Addr().(*net.TCPAddr).Port
	api := l2.Addr().(*net.TCPAddr).Port
	cfg := fmt.Sprintf(`{"experimental":{"clash_api":{"external_controller":"127.0.0.1:%d","secret":"local-test-value"}},"inbounds":[{"type":"mixed","tag":"test","listen":"127.0.0.1","listen_port":%d}]}`, api, p)
	return Instance{Kind: SingBox, Name: SingName(7), Version: "1.14.12", Port: p, Enabled: true, Options: map[string]string{"config": cfg, "apiPort": strconv.Itoa(api)}}
}

func TestSingValidation(t *testing.T) {
	for _, arch := range []string{"amd64", "arm64"} {
		pins := singReleases("linux", arch, false)
		musl := singReleases("linux", arch, true)
		if len(musl) != 2 || len(musl[0].Files) != 1 || musl[0].SHA256 == pins[0].SHA256 {
			t.Fatal("bad musl pins")
		}
		if len(pins) != 2 || len(pins[0].SHA256) != 64 || pins[0].SHA256 == pins[1].SHA256 || len(pins[1].Files) != 2 {
			t.Fatal("bad pins", arch)
		}
	}
	if len(singReleases("linux", "arm", false))+len(singReleases("darwin", "arm64", false)) != 0 {
		t.Fatal("unreviewed build")
	}
	m, _ := New(t.TempDir())
	defer m.Close()
	i := singFixture(t)
	if validateSing(i) != nil {
		t.Fatal("fixture")
	}
	for _, bad := range []string{"-1", "bad", "65536", i.Options["apiPort"], strconv.Itoa(i.Port), "4001,4001"} {
		i.Options["ports"] = bad
		if validateSing(i) == nil {
			t.Fatal("invalid port", bad)
		}
	}
	delete(i.Options, "ports")
	i.Options["config"] = strings.Replace(i.Options["config"], "127.0.0.1", "0.0.0.0", 1)
	if validateSing(i) == nil {
		t.Fatal("public API accepted")
	}
	for _, x := range []Instance{i, {Name: i.Name, Kind: "tor"}} {
		if _, e := m.Action("create", x); e == nil || !strings.Contains(e.Error(), "Inbounds") {
			t.Fatal("ownership bypass", e)
		}
	}
	i.Name = SingName(0)
	if m.SyncSing(i, false) == nil {
		t.Fatal("preview was applied")
	}
}

// A disabled inbound is known to a new manager by its row only.
func TestSingReservation(t *testing.T) {
	if len(drivers[SingBox].Releases) == 0 {
		t.Skip("no release for this platform")
	}
	m, e := New(t.TempDir())
	if e != nil {
		t.Fatal(e)
	}
	defer m.Close()
	i := singFixture(t)
	i.Version, i.Previous = "1.14.12", "1.14.11"
	m.HoldSing(i)
	for _, v := range []string{i.Version, i.Previous} {
		if m.Install(t.Context(), SingBox, v, nil, true) == nil {
			t.Fatal("removed a version a disabled inbound needs", v)
		}
	}
	if st := m.Snapshot().Instances; len(st) != 1 || st[0].Enabled || m.instances[i.Name].Options["config"] != "" {
		t.Fatal("not only a reservation", st)
	}
	i.Port, i.Previous = i.Port+1, ""
	m.HoldSing(i)
	if m.instances[i.Name].Port != i.Port || m.Install(t.Context(), SingBox, "1.14.11", nil, true) != nil {
		t.Fatal("an edit left the old reservation")
	}
	m.HoldSing(Instance{Kind: SingBox, Name: i.Name})
	if m.instances[i.Name].Version != i.Version {
		t.Fatal("unreadable settings dropped the reservation")
	}
}

// A core that runs but never opens its API must not stop the work on the others.
func TestSlowStartLeavesTheManagerFree(t *testing.T) {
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
	i := singFixture(t)
	real := drivers[SingBox]
	defer func() { drivers[SingBox] = real }()
	fake := real
	fake.Releases = []Release{{URL: "https://github.com/example/core", Version: i.Version, Files: map[string]string{"tool": "core"}, SHA256: fmt.Sprintf("%x", sha256.Sum256(buf.Bytes()))}}
	drivers[SingBox] = fake
	m, e := New(t.TempDir())
	if e != nil {
		t.Fatal(e)
	}
	defer m.Close()
	if e = m.Install(t.Context(), SingBox, i.Version, &http.Client{Transport: testArchive(buf.Bytes())}, false); e != nil {
		t.Fatal(e)
	}
	starting := func(start func()) (done chan bool) {
		t.Helper()
		done = make(chan bool)
		go func() { start(); close(done) }()
		for begin := time.Now(); m.SingEpoch(i.Name) == 0; time.Sleep(5 * time.Millisecond) {
			if time.Since(begin) > 2*time.Second {
				t.Fatal("the manager is locked, or nothing was started")
			}
		}
		begin := time.Now()
		if m.Snapshot(); time.Since(begin) > time.Second {
			t.Fatal("waited for the core that starts")
		}
		return done
	}
	<-starting(func() { e = m.SyncSing(i, false) })
	c := m.jobs[i.Name]
	if e == nil || m.SingEpoch(i.Name) != 0 || c.failures != 1 {
		t.Fatal("not reported as failed", e, c.failures)
	}
	c.retry = time.Now()
	<-starting(m.Tick)
	if m.SingEpoch(i.Name) != 0 || c.failures != 2 || c.retry.Before(time.Now()) {
		t.Fatal("lost the retry budget", c.failures)
	}
	// a stop meanwhile wins and is no failure
	c.retry = time.Now()
	done := starting(m.Tick)
	m.HoldSing(i)
	<-done
	if m.SingEpoch(i.Name) != 0 || c.failures != 0 || m.instances[i.Name].Enabled {
		t.Fatal("the start survived a stop", c.failures)
	}
}

func TestSingOfficialRuntime(t *testing.T) {
	if runtime.GOOS != "linux" || os.Getenv("SB_RELEASE") == "" {
		t.Skip("set SB_RELEASE to the official pinned Linux tar.gz")
	}
	m, e := New(t.TempDir())
	if e != nil {
		t.Fatal(e)
	}
	defer m.Close()
	i := singFixture(t)
	for version, path := range map[string]string{i.Version: os.Getenv("SB_RELEASE"), "1.14.11": os.Getenv("SB_PREVIOUS")} {
		if path == "" {
			continue
		}
		archive, e := os.ReadFile(path)
		if e != nil {
			t.Fatal(e)
		}
		if e = m.Install(t.Context(), SingBox, version, &http.Client{Transport: testArchive(archive)}, false); e != nil {
			t.Fatal(e)
		}
	}
	if e = m.CheckSing(i); e != nil || len(m.SingNames()) > 0 {
		t.Fatal("preflight", e)
	}
	if e = m.SyncSing(i, false); e != nil {
		t.Fatal(e)
	}
	epoch := m.SingEpoch(i.Name)
	if epoch == 0 || !probe(i) || !slices.Equal(m.SingNames(), []string{i.Name}) {
		t.Fatal("listener unavailable")
	}
	if e = m.SyncSing(i, false); e != nil || epoch != m.SingEpoch(i.Name) {
		t.Fatal("no-op restarted core", e)
	}
	if _, e = m.Action("stop", Instance{Name: i.Name}); e == nil {
		t.Fatal("ownership bypass")
	}
	if e = m.persist(Instance{Name: "other", Kind: "tor", Version: "system", Port: 11001}, false); e != nil {
		t.Fatal(e)
	}
	persisted, _ := os.ReadFile(filepath.Join(m.root, "instances.json"))
	state, _ := json.Marshal(m.Snapshot())
	if strings.Contains(string(state), "local-test-value") || strings.Contains(string(persisted), i.Name) {
		t.Fatal("secret or instance persisted")
	}
	if e = m.SetMaintenance(SingBox, true); e != nil {
		t.Fatal(e)
	}
	m.Tick()
	if m.SingEpoch(i.Name) != 0 || !m.Snapshot().Instances[0].Enabled {
		t.Fatal("watchdog restarted core or lost intent")
	}
	if e = m.SetMaintenance(SingBox, false); e != nil {
		t.Fatal(e)
	}
	m.Tick()
	if m.SingEpoch(i.Name) <= epoch || !probe(i) {
		t.Fatal("failed to resume")
	}
	if os.Getenv("SB_PREVIOUS") != "" {
		for _, v := range []string{"1.14.11", "1.14.12"} {
			i.Previous, i.Version = i.Version, v
			if e = m.SyncSing(i, false); e != nil || !probe(i) {
				t.Fatal("failed version change", e)
			}
			if m.Install(t.Context(), SingBox, i.Previous, nil, true) == nil {
				t.Fatal("removed rollback version")
			}
		}
	}
	bad := i
	bad.Options = maps.Clone(i.Options)
	bad.Options["config"] = strings.Replace(i.Options["config"], "mixed", "invalid", 1)
	if e = m.CheckSing(bad); e == nil || strings.Contains(e.Error(), "local-test-value") || !probe(i) {
		t.Fatal("invalid preflight disrupted core", e)
	}
	if m.SyncSing(bad, true) == nil || m.SingEpoch(i.Name) != 0 {
		t.Fatal("restored revoked users")
	}
	if e = m.SyncSing(i, true); e != nil || !probe(i) {
		t.Fatal("explicit restore", e)
	}
	stateFile := filepath.Join(m.root, "data", i.Name, "service-state")
	if e = os.WriteFile(stateFile, []byte("existing"), 0600); e != nil {
		t.Fatal(e)
	}
	m.HoldSing(i)
	m.Tick()
	if _, e = os.Stat(stateFile); e != nil || m.SingEpoch(i.Name) != 0 || m.instances[i.Name].Options["config"] != "" {
		t.Fatal("temporary hold lost service identity or retained credentials")
	}
	if e = m.SyncSing(i, false); e != nil || !probe(i) {
		t.Fatal("failed to resume retained instance", e)
	}
	m.DropSing(i.Name)
	if _, e = os.Stat(stateFile); !os.IsNotExist(e) {
		t.Fatal("state retained after deletion")
	}
	if len(m.SingNames()) != 0 || probe(i) {
		t.Fatal("still running")
	}
	file := "libcronet.so"
	if len(drivers[SingBox].Releases[0].Files) == 1 {
		file = "core"
	}
	if e = os.WriteFile(filepath.Join(m.bin(i.Kind, i.Version), file), []byte("corrupt"), 0700); e != nil || m.CheckSing(i) == nil {
		t.Fatal("accepted corrupt sidecar", e)
	}
}
