package coremgr

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const windWGFixture = `{
 "step":"done","premium":true,
 "locations":[{"country_code":"de","datacenters":[
 {"id":1,"city":"Berlin","wg_pubkey":"AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=","premium":0,"status":1},
 {"id":2,"city":"Frankfurt","wg_pubkey":"AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI=","premium":1,"status":1},
 {"id":3,"city":"Offline","wg_pubkey":"AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=","premium":0,"status":0}]}],
 "portmap":[{"heading":"WireGuard","use":"ip2","ports":["8443","443"]}],
 "nodes":[{"dc_id":1,"ip2":"192.0.2.1"},{"dc_id":2,"ip2":"192.0.2.2"},{"dc_id":2,"ip2":"192.0.2.2"},
 {"dc_id":2,"ip2":"192.0.2.3","fd":1},{"dc_id":3,"ip2":"192.0.2.4"},{"dc_id":4,"ip2":"192.0.2.5"},{"dc_id":1,"ip2":"127.0.0.1"}],
 "config":{"PresharedKey":"AwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwM=","AllowedIPs":"0.0.0.0/0","AllowedIPsV6":"::/0","HashedCIDR":["10.10.0.0/16"],"HashedCIDRv6":["fd00::/64"]}
}`

func TestWindPlan(t *testing.T) {
	var r windResponse
	if e := json.Unmarshal([]byte(windWGFixture), &r); e != nil {
		t.Fatal(e)
	}
	if len(r.peers()) != 2 {
		t.Fatal("inventory")
	}
	r.Premium = false
	if len(r.peers()) != 1 {
		t.Fatal("premium filter")
	}
	// Deterministic address derivation vector with bytes 0 through 31.
	var vector [32]byte
	for n := range vector {
		vector[n] = byte(n)
	}
	key := base64.StdEncoding.EncodeToString(vector[:])
	profile, e := r.wgProfile(key, key, r.peers()[0])
	if e != nil || !strings.Contains(profile, "10.10.205.41/32, fd00::630d:cd29:66c4:3366/128") || !strings.Contains(profile, "192.0.2.1:8443") {
		t.Fatal("desktop address derivation", e)
	}
	r.Config.AllowedIPs += "\nMTU = 1234"
	if _, e := r.wgProfile(key, key, r.peers()[0]); e == nil {
		t.Fatal("profile injection")
	}
	r.PortMap = nil
	if len(r.peers()) != 0 {
		t.Fatal("guessed endpoint")
	}
}

func TestWindPlanLogin(t *testing.T) {
	if os.Getenv("SB_RELEASE") == "" {
		t.Skip("requires sing-box archive")
	}
	m, e := New(t.TempDir())
	if e != nil {
		t.Fatal(e)
	}
	defer m.Close()
	raw, e := os.ReadFile(os.Getenv("SB_RELEASE"))
	if e != nil {
		t.Fatal(e)
	}
	i := Instance{Kind: VPN, Version: "1.14.12", Name: "wind-account", Options: map[string]string{"provider": "windscribe", "method": "wireguard", "account": "work"}}
	if e = m.Install(t.Context(), VPN, i.Version, &http.Client{Transport: testArchive(raw)}, false); e != nil {
		t.Fatal(e)
	}
	owner := [32]byte{1}
	creds := ProviderLogin{Email: "example", Password: "test-only"}
	a := creds
	var r windResponse
	if e = json.Unmarshal([]byte(windWGFixture), &r); e != nil {
		t.Fatal(e)
	}
	var pub string
	refresh := false
	const session = "fixture-session-no-export"
	revoked := 0
	run := func(_ context.Context, b []byte) (windResponse, error) {
		var in map[string]string
		if json.Unmarshal(b, &in) != nil {
			t.Fatal("input")
		}
		if in["action"] == "logout" {
			if len(in) != 2 || in["session"] != session {
				t.Fatal("unexpected logout payload")
			}
			revoked++
			return windResponse{Step: "logout"}, nil
		}
		if (in["keep"] == "yes") != (r.Session != "") {
			t.Fatal("unexpected retention request")
		}
		k := in["wireguard"]
		if refresh {
			if k != "refresh" {
				t.Fatal("refresh attempted registration")
			}
			return r, nil
		}
		if !nordWireGuardKey(k) {
			t.Fatal("missing public key")
		}
		if pub == "" {
			pub = k
			return windResponse{Step: "need_totp"}, nil
		}
		if pub != k || in["code"] != "123456" {
			t.Fatal("challenge mismatch")
		}
		return r, nil
	}
	call := func(action, host string, ok bool) string {
		t.Helper()
		v, e := m.windSignIn(t.Context(), owner, a, i, action, host, nil, run)
		if (e == nil) != ok || strings.Contains(v, session) || strings.Contains(v, creds.Password) || strings.Contains(v, r.Config.PresharedKey) {
			t.Fatal(action, e)
		}
		return v
	}
	var view struct{ ID, Step string }
	login := func() {
		t.Helper()
		if json.Unmarshal([]byte(call("windscribeLogin", "", true)), &view) != nil || view.ID == "" {
			t.Fatal("login")
		}
		a.ID = view.ID
	}
	login()
	a.Code = "123456"
	i.Name = "wrong"
	call("windscribeLogin", "", false)
	i.Name = "wind-account"
	login()
	a = ProviderLogin{ID: view.ID}
	if v := call("providerRelays", "locations", true); !strings.Contains(v, "Frankfurt") || strings.Contains(v, "Offline") || strings.Contains(v, "Key") {
		t.Fatal("location response")
	}
	call("providerCreate", "192.0.2.3", false)
	call("providerCreate", "192.0.2.2", true)
	old := m.instances[i.Name]
	exit, host, e := wgPlanExit(old, nil)
	if e != nil || host != "192.0.2.1" || exit.Options["plan"] != "" || !strings.Contains(exit.Options["profile"], r.Config.PresharedKey) {
		t.Fatal("dynamic peer", e)
	}
	if _, _, e = wgPlanExit(old, map[string]bool{"192.0.2.1": true, "192.0.2.2": true}); e == nil {
		t.Fatal("exhausted inventory")
	}
	refresh = true
	i.Port = old.Port
	a = creds
	a.Email = "wrong"
	call("windscribeLogin", "", false)
	a = creds
	r.Premium = false
	login()
	a = ProviderLogin{ID: view.ID}
	call("providerRefresh", "", true)
	next := m.instances[i.Name]
	if next.Options["profile"] != old.Options["profile"] || next.Options["planServers"] != "1" {
		t.Fatal("unexpected refresh")
	}

	if next.Options["planSession"] != "" {
		t.Fatal("retained by default")
	}
	a = creds
	a.SyncHours = 6
	call("windscribeLogin", "", false)
	a.KeepSession = true
	r.Session = session
	r.Used, r.Limit = new(uint64), new(uint64)
	*r.Limit = 2048
	login()
	a = ProviderLogin{ID: view.ID, Cancel: true}
	call("windscribeLogin", "", true)
	if revoked != 1 {
		t.Fatal("missing cancellation logout")
	}
	a = creds
	a.SyncHours = 6
	a.KeepSession = true
	login()
	a = ProviderLogin{ID: view.ID}
	call("providerRefresh", "", true)
	latest := m.instances[i.Name]
	if revoked != 1 || latest.Options["planSession"] != session || latest.Options["planHours"] != "6" || latest.Options["planUsed"] != "0" || latest.Options["planLimit"] != "2048" {
		t.Fatal("retention mismatch")
	}
	saved, e := os.ReadFile(filepath.Join(m.root, "instances.json"))
	if e != nil || strings.Contains(string(saved), session) {
		t.Fatal("session visible on disk")
	}
	restored, e := New(m.root)
	if e != nil {
		t.Fatal(e)
	}
	defer restored.Close()
	if restored.instances[i.Name].Options["planSession"] != session {
		t.Fatal("missing session after restart")
	}
	public, _ := json.Marshal(m.Snapshot())
	if strings.Contains(string(public), session) {
		t.Fatal("public session")
	}
	exit, _, e = wgPlanExit(latest, nil)
	if e != nil || exit.Options["planSession"] != "" {
		t.Fatal("session propagated to exit", e)
	}
}

func TestWindSessionSync(t *testing.T) {
	i := Instance{Kind: VPN, Options: map[string]string{"provider": "windscribe", "method": "wireguard", "planSession": "test-opaque", "profile": "unchanged"}}
	var r windResponse
	if e := json.Unmarshal([]byte(windWGFixture), &r); e != nil {
		t.Fatal(e)
	}
	used, limit := uint64(33), uint64(12345)
	r.Used, r.Limit = &used, &limit
	action := "sync"
	run := func(_ context.Context, b []byte) (windResponse, error) {
		var in map[string]string
		if json.Unmarshal(b, &in) != nil || len(in) != 2 || in["action"] != action || in["session"] != "test-opaque" {
			t.Fatal("invalid sync input")
		}
		return r, nil
	}
	plan, session, e := syncWindSession(t.Context(), i, false, run)
	peers, err := wgPlanPeers(plan)
	if e != nil || err != nil || len(peers) != 2 || session != "test-opaque" || i.Options["planUsed"] != "33" || i.Options["planLimit"] != "12345" || i.Options["profile"] != "unchanged" {
		t.Fatal("invalid sync", e, err)
	}
	r.Step = "expired"
	if _, _, e = syncWindSession(t.Context(), i, false, run); e != errSessionExpired {
		t.Fatal("revoked session")
	}
	r.Step = "failed"
	if _, _, e = syncWindSession(t.Context(), i, false, run); e == nil || e == errSessionExpired {
		t.Fatal("transient error reported expired")
	}
	action = "logout"
	r.Step = "logout"
	if p, s, e := syncWindSession(t.Context(), i, true, run); p != "" || s != "" || e != nil {
		t.Fatal("logout", e)
	}
	i.Options["planSession"] = "invalid\ntext"
	if _, _, e = syncWindSession(t.Context(), i, true, run); e == nil {
		t.Fatal("invalid token")
	}
}
