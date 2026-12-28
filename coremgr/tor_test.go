package coremgr

import (
	"os"
	"strings"
	"testing"
	"time"
)

func TestSystemTor(t *testing.T) {
	i := Instance{Kind: "tor", Version: "system", Port: 19053, Options: map[string]string{"exitCountry": "DE"}}
	s, e := prepareTor(i, t.TempDir(), "")
	if e != nil {
		t.Fatal(e)
	}
	cmd := strings.Join(s.Args, " ")
	if !strings.Contains(cmd, "127.0.0.1:19053") || !strings.Contains(cmd, "--ExitNodes {de}") {
		t.Fatal(cmd)
	}
	if os.Getenv("XUI_TOR_OFFLINE_TEST") == "1" {
		if e = s.Check(); e != nil {
			t.Fatal(e)
		}
	}
	i.Options["exitCountry"] = "us --ControlPort 1"
	if validateTor(i) == nil {
		t.Fatal("invalid options accepted")
	}
}

func TestTorApproval(t *testing.T) {
	m, err := New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	i := Instance{Name: "office", Kind: "tor", Version: "system", Port: 19053, Options: map[string]string{"exitCountry": "DE"}}
	if _, e := m.Action("create", i); e == nil || !strings.Contains(e.Error(), "confirmation") {
		t.Fatal(e)
	}
	m.instances[i.Name] = i
	m.jobs[i.Name] = &child{}
	for _, action := range []string{"edit", "start", "restart"} {
		if _, e := m.Action(action, Instance{Name: i.Name}); e == nil || !strings.Contains(e.Error(), "confirmation") {
			t.Fatal(action, e)
		}
	}
	stale := i
	stale.Options = map[string]string{"exitCountry": "NL"}
	if _, e := m.ConfirmedAction("restart", stale, true); e == nil || !strings.Contains(e.Error(), "preview") {
		t.Fatal(e)
	}
	if _, e := m.Action("stop", Instance{Name: i.Name}); e != nil {
		t.Fatal(e)
	}
	for _, code := range []string{"", "de", "US", "JP"} {
		if e := checkTorCountry(code); e != nil {
			t.Fatal(code, e)
		}
	}
	for _, code := range []string{"XX", "ZZ", "EU", "USA", "?"} {
		if e := checkTorCountry(code); e == nil {
			t.Fatal("accepted", code)
		}
	}
}

func TestSystemTorLifecycle(t *testing.T) {
	if os.Getenv("XUI_TOR_OFFLINE_TEST") != "1" {
		t.Skip("isolated Tor test only")
	}
	if _, e := os.Stat("/.dockerenv"); e != nil {
		t.Fatal("requires offline container")
	}
	m, err := New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	i := Instance{Name: "offline", Kind: "tor", Version: "system", Options: map[string]string{"exitCountry": "DE"}}
	act := func(action string) {
		t.Helper()
		if _, e := m.ConfirmedAction(action, i, true); e != nil {
			t.Fatal(action, e)
		}
	}
	act("create")
	i = m.Snapshot().Instances[0].Instance
	waitReady := func() {
		t.Helper()
		deadline := time.Now().Add(5 * time.Second)
		for time.Now().Before(deadline) {
			if probe(i) && m.Snapshot().Instances[0].Running {
				return
			}
			time.Sleep(100 * time.Millisecond)
		}
		t.Fatal("Tor did not open local SOCKS", m.Snapshot().Instances)
	}
	act("start")
	waitReady()
	i.Options["exitCountry"] = ""
	act("edit")
	waitReady()
	// Force an immediate startup failure limited to the replacement process.
	original := drivers["tor"]
	defer func() { drivers["tor"] = original }()
	broken := original
	broken.Prepare = func(replacement Instance, dir, bin string) (Launch, error) {
		spec, e := original.Prepare(replacement, dir, bin)
		if replacement.Options["exitCountry"] == "NL" {
			spec.Args = append(spec.Args, "--InvalidTorTestOption", "1")
		}
		return spec, e
	}
	drivers["tor"] = broken
	replacement := i
	replacement.Options = map[string]string{"exitCountry": "NL"}
	if _, e := m.ConfirmedAction("edit", replacement, true); e == nil {
		t.Fatal("broken Tor process accepted")
	}
	waitReady()
	if m.Snapshot().Instances[0].Options["exitCountry"] != "" {
		t.Fatal("previous Tor settings were not restored")
	}
	act("stop")
	if probe(i) {
		t.Fatal("listener still active")
	}
	act("delete")
}
