package coremgr

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestPlanPublicSync(t *testing.T) {
	m, e := New(t.TempDir())
	if e != nil {
		t.Fatal(e)
	}
	defer m.Close()
	i := Instance{Name: "test", Kind: VPN, Port: 14601, Options: map[string]string{"provider": "nord", "method": "socks5", "profile": fmt.Sprintf(`{"server":"nl.socks.nordhold.net:1080","username":"fixture","password":%q}`, vpnTestSecret())}}
	m.instances[i.Name] = i
	m.jobs[i.Name] = &child{}
	if !publicSync(i) || syncDue(i, time.Now().Unix()) {
		t.Fatal("unexpected default")
	}
	action := func(a string, h int) error { return m.PlanAction(t.Context(), a, i, h, nil) }
	if action("planSchedule", 7) == nil || action("planLogout", 0) == nil {
		t.Fatal("unsupported action")
	}
	if e = action("planSchedule", 6); e != nil {
		t.Fatal(e)
	}
	started, release := make(chan struct{}), make(chan struct{})
	m.SetProviderCatalogClient(&http.Client{Transport: transferStub(func(r *http.Request) (*http.Response, error) {
		close(started)
		<-release
		return testArchive("se.socks.nordhold.net").RoundTrip(r)
	})})
	m.SyncDuePlans(nil)
	select {
	case <-started:
	case <-time.After(3 * time.Second):
		t.Fatal("not scheduled")
	}
	if action("planSync", 0) != errPlanBusy {
		t.Fatal("concurrent sync")
	}
	close(release)
	deadline := time.Now().Add(3 * time.Second)
	for m.Snapshot().Instances[0].PlanSyncStatus == "busy" && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	st := m.Snapshot().Instances[0]
	if st.PlanSyncStatus != "ok" || !st.PlanPublic || st.PlanSession || st.PlanSyncHours != 6 || st.PlanUpdated == 0 {
		t.Fatal("missing status")
	}
	current := m.instances[i.Name]
	if !useSyncedCatalog(current) || syncDue(current, st.PlanUpdated+21599) || !syncDue(current, st.PlanUpdated+21600) {
		t.Fatal("sync interval")
	}
	m.SetProviderCatalogClient(&http.Client{Transport: testArchive("invalid")})
	if action("planSync", 0) != errPlanSync {
		t.Fatal("bad catalog accepted")
	}
	ctx := context.WithValue(t.Context(), catalogContext{}, catalogData{read: m.catalogs})
	if _, host, e := buildExit(ctx, m.catalogClient, current, nil); e != nil || host != "se.socks.nordhold.net" {
		t.Fatal("last good catalog lost")
	}
	if action("planSchedule", 0) != nil || syncDue(m.instances[i.Name], st.PlanUpdated+96000) {
		t.Fatal("schedule not disabled")
	}
	if !useSyncedCatalog(m.instances[i.Name]) {
		t.Fatal("manual refresh discarded immediately")
	}
	for _, key := range planFields {
		x := Instance{Options: map[string]string{key: "fake"}}
		if applyPlanFields(i, &x, false) == nil {
			t.Fatal("injected", key)
		}
	}
}

func TestPlanSaveFailure(t *testing.T) {
	m, e := New(t.TempDir())
	if e != nil {
		t.Fatal(e)
	}
	defer m.Close()
	raw, e := json.Marshal([]wgPlanPeer{{RelayLocation{"192.0.2.1", "DE", "Berlin"}, 443, "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE="}})
	if e != nil {
		t.Fatal(e)
	}
	old := protonSession{UID: "fixture-uid", AccessToken: rand.Text(), RefreshToken: rand.Text()}
	rotated := protonSession{UID: old.UID, AccessToken: rand.Text(), RefreshToken: rand.Text()}
	i := Instance{Name: "test", Kind: VPN, Port: 14602, Options: map[string]string{"provider": "proton", "method": "wireguard", "accountID": "fixture", "plan": string(raw), "planOwner": planID("fixture"), "planServers": "1", "planUpdated": "1", "planHours": "24", "planStatus": "ok", "planSession": old.encode()}}
	m.instances[i.Name] = i
	m.jobs[i.Name] = &child{}
	if e = m.persist(i, false); e != nil {
		t.Fatal(e)
	}
	refreshed, lists := 0, 0
	m.SetProviderCatalogClient(&http.Client{Transport: transferStub(func(r *http.Request) (*http.Response, error) {
		switch {
		case r.URL.Path == "/auth/refresh":
			refreshed++
			reply, _ := json.Marshal(map[string]any{"Code": 1000, "UID": rotated.UID, "AccessToken": rotated.AccessToken, "RefreshToken": rotated.RefreshToken, "Scopes": []string{"vpn"}})
			return testArchive(reply).RoundTrip(r)
		case r.Header.Get("Authorization") == "Bearer "+old.AccessToken:
			return &http.Response{StatusCode: 401, Body: http.NoBody}, nil
		}
		lists++
		return nil, errors.New("offline")
	})})
	key := filepath.Join(m.root, providerKey)
	if e = os.Chmod(key, 0644); e != nil {
		t.Fatal(e)
	}
	for range 3 {
		_ = m.PlanAction(t.Context(), "planAuto", i, 0, nil)
	}
	o := m.instances[i.Name].Options
	if refreshed != 1 || lists != 1 {
		t.Fatal("no backoff", refreshed, lists)
	}
	if o["planSession"] != rotated.encode() || o["planStatus"] != "error" || o["plan"] != string(raw) || o["planUpdated"] != "1" {
		t.Fatal("rotated session lost or unsaved result reported")
	}
	if e = os.Chmod(key, 0600); e != nil {
		t.Fatal(e)
	}
	if e = m.PlanAction(t.Context(), "planSchedule", i, 12, nil); e != nil {
		t.Fatal(e)
	}
	restored, e := New(m.root)
	if e != nil {
		t.Fatal(e)
	}
	defer restored.Close()
	if restored.instances[i.Name].Options["planSession"] != rotated.encode() {
		t.Fatal("rotated session not saved later")
	}
}

func TestWindLogoutKeepsSession(t *testing.T) {
	m, e := New(t.TempDir())
	if e != nil {
		t.Fatal(e)
	}
	defer m.Close()
	raw, _ := json.Marshal([]wgPlanPeer{{RelayLocation{"192.0.2.1", "DE", "Berlin"}, 443, "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE="}})
	i := Instance{Name: "test", Kind: VPN, Port: 14603, Options: map[string]string{"provider": "windscribe", "method": "wireguard", "accountID": "fixture", "plan": string(raw), "planOwner": planID("fixture"), "planServers": "1", "planUpdated": "1", "planSession": "test-opaque"}}
	m.instances[i.Name] = i
	m.jobs[i.Name] = &child{}
	logout := func() error { return m.PlanAction(t.Context(), "planLogout", i, 0, nil) }
	kept := func() bool { return m.instances[i.Name].Options["planSession"] == "test-opaque" }
	m.windLogin.Lock()
	e = logout()
	m.windLogin.Unlock()
	if e != errSessionKept || !kept() {
		t.Fatal("token dropped while the helper was busy", e)
	}
	bundle := wsBundle
	defer func() { wsBundle = bundle }()
	wsBundle = os.DirFS(t.TempDir())
	for _, state := range []string{`{"Active":"manual"}`, `{"Active":"1.5.51-3"}`, `{"Active":"1.5.51-4"}`, `{`} {
		if e = os.WriteFile(filepath.Join(m.root, wsStateFile), []byte(state), 0600); e != nil {
			t.Fatal(e)
		}
		if e = logout(); e != errSessionKept || !kept() {
			t.Fatal("token dropped without contacting Windscribe", state, e)
		}
	}
	// No build without a bundle can sign out, and a retained session blocks deletion.
	wsBundle = nil
	if e = logout(); e != errRemoteLogout || kept() {
		t.Fatal("profile cannot be released", e)
	}
}

// Closing the panel while the list loads must not lose the token pair that replaced the old one.
func TestCloseKeepsARotatedSession(t *testing.T) {
	m, e := New(t.TempDir())
	if e != nil {
		t.Fatal(e)
	}
	old := protonSession{rand.Text(), rand.Text(), rand.Text()}
	rotated := protonSession{old.UID, rand.Text(), rand.Text()}
	i := Instance{Name: "test", Kind: VPN, Port: 14602, Options: map[string]string{"provider": "proton", "method": "wireguard", "plan": `[{"country":"DE"}]`, "planOwner": planID("fixture"), "planStatus": "ok", "planSession": old.encode()}}
	m.instances[i.Name] = i
	m.jobs[i.Name] = &child{}
	loading := make(chan struct{})
	m.SetProviderCatalogClient(&http.Client{Transport: transferStub(func(r *http.Request) (*http.Response, error) {
		switch {
		case r.URL.Path == "/auth/refresh":
			reply, _ := json.Marshal(map[string]any{"Code": 1000, "UID": rotated.UID, "AccessToken": rotated.AccessToken, "RefreshToken": rotated.RefreshToken, "Scopes": []string{"vpn"}})
			return testArchive(reply).RoundTrip(r)
		case r.Header.Get("Authorization") == "Bearer "+old.AccessToken:
			return &http.Response{StatusCode: 401, Body: http.NoBody}, nil
		}
		close(loading)
		<-r.Context().Done()
		return nil, r.Context().Err()
	})})
	go m.PlanAction(context.Background(), "planSync", i, 0, nil)
	<-loading
	m.Close()
	if m.instances[i.Name].Options["planSession"] != rotated.encode() {
		t.Error("the rotated session is lost")
	}
}
