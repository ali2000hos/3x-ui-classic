package coremgr

import (
	"encoding/json"
	"fmt"
	"maps"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mhsanaei/3x-ui/v2/internal/util/wireguard"
)

func TestVerifiedPlanLifecycle(t *testing.T) {
	if os.Getenv("SB_RELEASE") == "" {
		t.Skip("requires sing-box archive")
	}
	dir := t.TempDir()
	m, e := New(dir)
	if e != nil {
		t.Fatal(e)
	}
	defer m.Close()
	b, e := os.ReadFile(os.Getenv("SB_RELEASE"))
	if e != nil {
		t.Fatal(e)
	}
	if e = m.Install(t.Context(), VPN, "1.14.12", &http.Client{Transport: testArchive(b)}, false); e != nil {
		t.Fatal(e)
	}
	private, pub, _ := wireguard.GenerateWireguardKeypair()
	_, other, _ := wireguard.GenerateWireguardKeypair()
	profile := MullvadRelay{endpoint: "192.0.2.1:51820", gateway: "10.2.0.1", key: pub}.profile(private, "10.2.0.2/32")
	plan := func(n int) string {
		data, e := json.Marshal([]wgPlanPeer{{RelayLocation: RelayLocation{fmt.Sprintf("192.0.2.%d", n), "DE", "Berlin"}, Port: 51820, Key: other}})
		if e != nil {
			t.Fatal(e)
		}
		return string(data)
	}
	base := Instance{Name: "authorized", Kind: VPN, Version: "1.14.12", Options: map[string]string{"provider": "proton", "method": "wireguard", "account": "work", "profile": profile, "plan": plan(2)}}
	if _, e = m.ConfirmedAction("create", base, true); e == nil {
		t.Fatal("untrusted plan accepted")
	}
	if _, e = m.savePlan("providerCreate", base, "login-1", 1); e != nil {
		t.Fatal(e)
	}
	state := m.Snapshot().Instances[0]
	if !state.DynamicVPN || state.PlanServers != 1 || state.PlanUpdated == 0 || state.Options["accountID"] == "" {
		t.Fatal("missing plan metadata")
	}
	locations, err := m.PlanLocations(state.Instance)
	if err != nil || !strings.Contains(locations, "192.0.2.2") || strings.Contains(locations, other) || strings.Contains(locations, "Key") {
		t.Fatal("server browser redaction", err)
	}
	if _, err = m.PlanLocations(base); err == nil {
		t.Fatal("browser missing account binding")
	}
	stored := m.instances[base.Name]
	if (vpnChoice{Provider: "proton", Method: "wireguard", Account: "work"}).matches(stored) {
		t.Fatal("legacy label crossed into plan account")
	}
	if !(vpnChoice{Provider: "proton", Method: "wireguard", Account: state.Options["accountID"]}).matches(stored) {
		t.Fatal("plan ID not routable")
	}
	if _, e = m.ConfirmedAction("edit", state.Instance, true); e != nil {
		t.Fatal("blank edit", e)
	}
	if _, e = m.existingPlanProfile(state.Instance, "login-2"); e == nil {
		t.Fatal("cross-account key reuse")
	}
	if got, e := m.existingPlanProfile(state.Instance, "login-1"); e != nil || got != profile {
		t.Fatal("missing original device")
	}
	request := base
	request.Port = state.Port
	request.Options = maps.Clone(base.Options)
	request.Options["plan"] = plan(3)
	if _, e = m.savePlan("providerRefresh", request, "login-2", 1); e == nil {
		t.Fatal("wrong owner")
	}
	if _, e = m.ConfirmedAction("start", state.Instance, true); e != nil {
		t.Fatal(e)
	}
	if _, e = m.savePlan("providerRefresh", request, "login-1", 1); e == nil {
		t.Fatal("running refresh")
	}
	if _, e = m.ConfirmedAction("stop", state.Instance, true); e != nil {
		t.Fatal(e)
	}
	if _, e = m.savePlan("providerRefresh", request, "login-1", 1); e != nil {
		t.Fatal(e)
	}
	b, e = os.ReadFile(filepath.Join(dir, "instances.json"))
	if e != nil {
		t.Fatal(e)
	}
	visible, _ := json.Marshal(m.Snapshot())
	for _, secret := range []string{"192.0.2.3", "login-1", private, pub, other, planID("login-1")} {
		if strings.Contains(string(b), secret) || strings.Contains(string(visible), secret) {
			t.Fatal("vault/snapshot disclosure")
		}
	}
	restored, e := New(dir)
	if e != nil {
		t.Fatal(e)
	}
	defer restored.Close()
	source := restored.instances[base.Name]
	if source.Options["profile"] != profile || source.Options["accountID"] != state.Options["accountID"] {
		t.Fatal("refresh changed source")
	}
	next, id, e := buildExit(t.Context(), nil, source, nil)
	if e != nil || id != "192.0.2.3" || !strings.Contains(next.Options["profile"], other) {
		t.Fatal("refresh lost", e)
	}
	if _, _, e = buildExit(t.Context(), nil, source, map[string]bool{id: true}); e == nil {
		t.Fatal("escaped authorized plan")
	}
}
