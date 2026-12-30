package coremgr

import (
	"encoding/json"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestGostLiveTransfer(t *testing.T) {
	if os.Getenv("GOST22") == "" {
		t.Skip("set GOST22 to run real transfer checks")
	}
	m, err := New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	for _, release := range drivers["gost"].Releases {
		bin := gostInstallTest(t, m, release)
		t.Run(release.Version+"/managed", func(t *testing.T) { gostLiveManaged(t, m, release.Version) })
		for _, mode := range []string{"tcp", "udp", "rtcp", "rudp", "reverse"} {
			t.Run(release.Version+"/"+mode, func(t *testing.T) { gostTestTransfer(t, bin, mode, true) })
		}
	}
}

func TestGostLiveGuardrails(t *testing.T) {
	m, err := New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	i := Instance{Kind: "gost", Name: "live", Version: "v3.3.3", Port: 12490, Enabled: true, Options: map[string]string{"mode": "tcp", "targets": "example.test:80"}}
	if m.gostLiveEligible(i, i) {
		t.Fatal("enabled by default")
	}
	i.Options["liveTargets"] = "on"
	for _, mode := range []string{"socks5", "tunnel-bind", "tunnel-server", "tunnel-connect"} {
		i.Options["mode"] = mode
		if validateGostLive(i) == nil {
			t.Fatal(mode)
		}
	}
	i.Options["mode"] = "tcp"
	next := i
	next.Options = maps.Clone(i.Options)
	next.Options["targets"] = "example.test:443"
	if !m.gostLiveEligible(i, next) {
		t.Fatal("target-only edit requires restart")
	}
	for _, f := range gostFields {
		if f.Key == "targets" {
			continue
		}
		next.Options[f.Key] = "changed"
		if m.gostLiveEligible(i, next) {
			t.Fatalf("unsafe live change to %s", f.Key)
		}
		next.Options[f.Key] = i.Options[f.Key]
	}
	// A failed node list replacement must undo the persisted change.
	m.instances[i.Name] = i
	c := &child{}
	if err = m.applyGostLive(i, next, c); err == nil || !strings.Contains(err.Error(), "restored") {
		t.Fatal(err)
	}
	data, err := os.ReadFile(filepath.Join(m.root, "instances.json"))
	var saved []Instance
	if err != nil || json.Unmarshal(data, &saved) != nil || len(saved) != 1 || saved[0].Options["targets"] != i.Options["targets"] || m.instances[i.Name].Options["targets"] != i.Options["targets"] {
		t.Fatal("failed rollback", err)
	}
}

func gostLiveManaged(t *testing.T, m *Manager, version string) {
	backend := func(name string) string {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, name+r.RemoteAddr) }))
		t.Cleanup(srv.Close)
		return srv.Listener.Addr().String()
	}
	first, second := backend("initial/"), backend("changed/")
	i := Instance{Kind: "gost", Name: "live", Version: version, Port: gostTestPort(t), Options: map[string]string{"mode": "tcp", "liveTargets": "on", "targets": first}}
	run := func(action string) {
		t.Helper()
		if _, err := m.ConfirmedAction(action, i, true); err != nil {
			t.Fatal(action, err)
		}
	}
	run("create")
	run("start")
	defer func() { run("stop"); run("delete") }()
	keep := &http.Client{Transport: &http.Transport{}, Timeout: time.Second}
	defer keep.CloseIdleConnections()
	fresh := &http.Client{Transport: &http.Transport{DisableKeepAlives: true}, Timeout: time.Second}
	read := func(c *http.Client) string {
		resp, err := c.Get("http://" + addr(i))
		if err != nil {
			return ""
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return string(b)
	}
	wait := func(c *http.Client, prefix string) string {
		t.Helper()
		for end := time.Now().Add(4 * time.Second); time.Now().Before(end); time.Sleep(70 * time.Millisecond) {
			if got := read(c); strings.HasPrefix(got, prefix) {
				return got
			}
		}
		t.Fatalf("unreachable %s", prefix)
		return ""
	}
	stream := wait(keep, "initial/")
	i.Options["_impact"] = "save only (stopped)"
	if _, err := m.ConfirmedAction("edit", i, true); err == nil || !strings.Contains(err.Error(), "preview again") {
		t.Fatal("accepted stale preview", err)
	}
	delete(i.Options, "_impact")
	pid := m.Snapshot().Instances[0].PID
	i.Options["targets"] = second
	if _, err := m.Action("edit", i); err == nil {
		t.Fatal("accepted unconfirmed edit")
	}
	if preview, err := m.GostPreview(i); err != nil || !strings.Contains(preview, "existing streams stay open") {
		t.Fatal("missing impact", err)
	}
	i.Options["_impact"] = m.gostImpact(m.instances[i.Name], i)
	run("edit")
	delete(i.Options, "_impact")
	if _, ok := m.instances[i.Name].Options["_impact"]; ok {
		t.Fatal("persisted preview metadata")
	}
	wait(fresh, "changed/")
	if m.Snapshot().Instances[0].PID != pid || read(keep) != stream {
		t.Fatal("active stream interrupted")
	}
	file, err := os.Stat(filepath.Join(m.root, "data", i.Name, "gost-targets.json"))
	if err != nil || file.Mode().Perm() != 0600 {
		t.Fatal("unsafe node list", err)
	}
	i.Options["targets"] = addr(i)
	if _, err := m.ConfirmedAction("edit", i, true); err == nil {
		t.Fatal("accepted listener as target")
	}
	wait(fresh, "changed/")
	i.Options["targets"] = first
	run("edit")
	wait(fresh, "initial/")
	if read(keep) != stream {
		t.Fatal("rollback interrupted active stream")
	}
	i.Options["rate"] = "10"
	if preview, err := m.GostPreview(i); err != nil || !strings.Contains(preview, "restart") {
		t.Fatal("unsafe change missing restart warning", err)
	}
}
