package coremgr

import (
	"context"
	"os"
	"path/filepath"
	"testing"
)

func TestWSNetLifecycle(t *testing.T) {
	t.Setenv("XUI_WINDSCRIBE_LOGIN_SHA256", "")
	root := filepath.Join(t.TempDir(), "cores with spaces")
	m, err := New(root)
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	state, enabled := m.WSNetStatus()
	if enabled || len(state.Installed) != 0 || state.Invalid {
		t.Fatal(state)
	}
	for _, v := range []string{"manual", "", "../../../etc", "1.5.51-5"} {
		if m.ChangeWSNet(t.Context(), v, false) == nil {
			t.Fatal("unapproved version", v)
		}
	}
	if len(state.Versions) == 0 {
		if m.ChangeWSNet(t.Context(), wsVersions[0], false) == nil {
			t.Fatal("missing bundle")
		}
		return
	}
	first, latest := state.Versions[1], state.Versions[0]
	check := func(active, previous string) {
		t.Helper()
		s, ok := m.WSNetStatus()
		if !m.WindscribeWireGuardLoginAvailable() || m.WindscribeSessionAvailable() != (active == windSessionVersion) {
			t.Fatal("wrong helper capabilities")
		}
		if !ok || s.Active != active || s.Previous != previous || s.Invalid {
			t.Fatal(s)
		}
	}
	if err = m.ChangeWSNet(t.Context(), first, false); err != nil {
		t.Fatal(err)
	}
	check(first, "")
	m.windLogin.current = &providerFlow{}
	busy, _ := m.WSNetStatus()
	if !busy.Busy || m.ChangeWSNet(t.Context(), latest, false) == nil {
		t.Fatal("challenge not protected")
	}
	m.windLogin.current = nil
	cancelled, cancel := context.WithCancel(t.Context())
	cancel()
	if m.ChangeWSNet(cancelled, latest, false) == nil {
		t.Fatal("cancelled update")
	}
	check(first, "")
	if err = m.ChangeWSNet(t.Context(), latest, false); err != nil {
		t.Fatal(err)
	}
	check(latest, first)
	if m.ChangeWSNet(t.Context(), latest, true) == nil {
		t.Fatal("stale rollback")
	}
	other, err := New(root)
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	s, ok := other.WSNetStatus()
	if !ok || s.Previous != first || s.Active != latest {
		t.Fatal("lost after restart")
	}
	if err = m.ChangeWSNet(t.Context(), first, true); err != nil {
		t.Fatal(err)
	}
	check(first, latest)
	for _, input := range []string{`{"wireguard":"refresh","keep":"yes"}`, `{"session":"test","action":"sync"}`, `{"session":"test","action":"logout"}`} {
		if _, e := m.runWindLogin(t.Context(), []byte(input)); e != errWindSessionVersion {
			t.Fatal("session sent to legacy helper")
		}
	}
	path := filepath.Join(m.bin("wsnet", latest), "libwsnet.so")
	if err = os.WriteFile(path, []byte("modified"), 0700); err != nil {
		t.Fatal(err)
	}
	if m.ChangeWSNet(t.Context(), latest, true) == nil {
		t.Fatal("rollback accepted corruption")
	}
	check(first, latest)
	if state, _ = m.WSNetStatus(); len(state.Installed) != 1 {
		t.Fatal("corrupt previous version offered as installed")
	}
	if err = m.ChangeWSNet(t.Context(), latest, false); err != nil {
		t.Fatal(err)
	}
	check(latest, first)
	if err = os.WriteFile(path, []byte("modified"), 0700); err != nil {
		t.Fatal(err)
	}
	if _, err = m.runWindLogin(t.Context(), nil); err == nil {
		t.Fatal("accepted corrupt dependency")
	}
	if s, ok = m.WSNetStatus(); ok || !s.Invalid {
		t.Fatal("missing repair status")
	}
	if err = m.ChangeWSNet(t.Context(), latest, false); err != nil {
		t.Fatal(err)
	}
	check(latest, first)
	if _, err = os.Stat(filepath.Join(root, "instances.json")); !os.IsNotExist(err) {
		t.Fatal("touched user profiles")
	}
}

func TestWSNetWithoutBundle(t *testing.T) {
	bundle := wsBundle
	wsBundle = nil
	defer func() { wsBundle = bundle }()
	m, err := New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	path := filepath.Join(m.root, wsStateFile)
	state := []byte(`{"Active":"1.5.51-4","Previous":"manual"}`)
	if err = os.WriteFile(path, state, 0600); err != nil {
		t.Fatal(err)
	}
	s, _ := m.WSNetStatus()
	if s.Invalid || s.Active != "" || s.Previous != "" {
		t.Fatal("managed helper still selected", s)
	}
	for _, v := range []string{"manual", "1.5.51-4"} {
		if m.ChangeWSNet(t.Context(), v, true) == nil || m.ChangeWSNet(t.Context(), v, false) == nil {
			t.Fatal("changed without a bundle")
		}
	}
	if raw, e := os.ReadFile(path); e != nil || string(raw) != string(state) {
		t.Fatal("saved choice lost")
	}
}
