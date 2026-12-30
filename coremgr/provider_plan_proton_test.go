package coremgr

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/mhsanaei/3x-ui/v2/internal/util/wireguard"
)

func protonPlanTestRows(t *testing.T) []any {
	t.Helper()
	var rows []any
	for idx := range 5 {
		_, pub, e := wireguard.GenerateWireguardKeypair()
		if e != nil {
			t.Fatal(e)
		}
		row := map[string]any{"Status": 1, "Domain": "ch.protonvpn.net", "EntryIP": fmt.Sprintf("192.0.2.%d", idx+1), "X25519PublicKey": pub, "EntryPerProtocol": map[string]any{"WireGuardTCP": map[string]any{"IPv4": fmt.Sprintf("192.0.2.%d", idx+10), "Ports": []int{8443}}}}
		logical := map[string]any{"Status": 1, "Tier": 0, "ExitCountry": "CH", "City": "Zurich", "Servers": []any{row}}
		switch idx {
		case 1:
			logical["Tier"] = 2
		case 2:
			logical["Status"] = 0
		case 3:
			logical["VPNGatewayID"] = "private"
		case 4:
			row["Status"] = 0
		}
		rows = append(rows, logical)
	}
	return rows
}

func TestProtonPlan(t *testing.T) {
	data, _ := json.Marshal(map[string]any{"Code": 1000, "LogicalServers": protonPlanTestRows(t)})
	c := &http.Client{Transport: testArchive(data)}
	plan, e := fetchProtonPlan(t.Context(), c, "Bearer fixture", "wg-tcp", 2)
	peers, e2 := wgPlanPeers(plan)
	if e != nil || e2 != nil || len(peers) != 2 || peers[0].Host != "192.0.2.10" || peers[0].Port != 8443 {
		t.Fatal("tier or port", e, e2)
	}
	if _, e = wgPlanPeers(strings.Replace(plan, "192.0.2.10", "127.0.0.1", 1)); e == nil {
		t.Fatal("private peer")
	}
	var registrations, removals int
	client := &http.Client{Transport: transferStub(func(req *http.Request) (*http.Response, error) {
		if req.URL.String() != protonCertURL || req.Header.Get("Authorization") != "Bearer fixture" {
			t.Fatal("untrusted registration")
		}
		body := map[string]string{}
		if json.NewDecoder(req.Body).Decode(&body) != nil {
			t.Fatal("request")
		}
		result := map[string]any{"Code": 1000}
		switch req.Method {
		case "POST":
			if len(body) != 3 || body["Mode"] != "persistent" || !nordWireGuardKey(body["ClientPublicKey"]) {
				t.Fatal("registration body")
			}
			registrations++
			result["ClientKey"] = body["ClientPublicKey"]
			result["Mode"] = "persistent"
			result["SerialNumber"] = "issued"
			result["ExpirationTime"] = time.Now().Add(time.Hour).Unix()
		case "DELETE":
			if len(body) != 1 || body["SerialNumber"] != "issued" {
				t.Fatal("wrong rollback")
			}
			removals++
		default:
			t.Fatal("unexpected method")
		}
		b, _ := json.Marshal(result)
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(string(b)))}, nil
	})}
	f := &providerFlow{client: client, id: "fixture-session", profile: "Bearer fixture", plan: plan, planOwner: "fixture-owner"}
	i := Instance{Kind: VPN, Version: "1.14.12", Name: "account", Options: map[string]string{"provider": "proton", "method": "wg-tcp"}}
	m, e := New(t.TempDir())
	if e != nil {
		t.Fatal(e)
	}
	defer m.Close()
	if _, e = m.saveProtonPlan(context.Background(), "providerCreate", i, f, "192.0.2.12"); e == nil || registrations != 0 {
		t.Fatal("registration on denied relay")
	}
	if _, e = m.saveProtonPlan(t.Context(), "invalid", i, f, ""); e == nil || registrations != 1 || removals != 1 {
		t.Fatal("rollback")
	}
	if os.Getenv("SB_RELEASE") == "" {
		t.Skip("official archive required")
	}
	raw, e := os.ReadFile(os.Getenv("SB_RELEASE"))
	if e != nil {
		t.Fatal(e)
	}
	if e = m.Install(t.Context(), VPN, "1.14.12", &http.Client{Transport: testArchive(raw)}, false); e != nil {
		t.Fatal(e)
	}
	if _, e = m.saveProtonPlan(t.Context(), "providerCreate", i, f, peers[0].Host); e != nil {
		t.Fatal(e)
	}
	base := m.instances[i.Name]
	if validatePlan(base) != nil || strings.Contains(base.Options["plan"], "fixture") {
		t.Fatal("missing or unsafe plan")
	}
	next, id, e := wgPlanExit(base, nil)
	if e != nil || id != peers[1].Host || next.Options["plan"] != "" || next.Options["extra"] != `{"endpoint":"192.0.2.11:8443"}` {
		t.Fatal("wrong exit", e)
	}
	checkTorGuardProfile(t, next)
	onlyCurrent := map[string]bool{peers[1].Host: true}
	if _, host, e := wgPlanExit(base, onlyCurrent); e != nil || host != peers[0].Host {
		t.Fatal("identical source unavailable", e)
	}
	stale := base
	stale.Options = maps.Clone(base.Options)
	stale.Options["revoked"] = "1"
	if validatePlan(stale) != nil {
		t.Fatal("revocation must not invalidate stored plan")
	}
	if _, _, e := wgPlanExit(stale, nil); e == nil {
		t.Fatal("revoked plan used")
	}
	delete(stale.Options, "revoked")
	changedKey, changedPort := peers[0], peers[0]
	changedKey.Key = peers[1].Key
	changedPort.Port++
	for _, row := range []wgPlanPeer{changedKey, changedPort} {
		raw, _ := json.Marshal([]wgPlanPeer{row})
		stale.Options["plan"] = string(raw)
		if _, _, e := wgPlanExit(stale, nil); e == nil {
			t.Fatal("stale source reused")
		}
	}
	if _, _, e = wgPlanExit(base, map[string]bool{peers[0].Host: true, peers[1].Host: true}); e == nil {
		t.Fatal("escaped authorized plan")
	}
	i.Port = base.Port
	f.planOwner = "another"
	if _, e = m.saveProtonPlan(t.Context(), "providerRefresh", i, f, ""); e == nil {
		t.Fatal("wrong account refreshed")
	}
	token := protonSession{"example-uid", "private-access", "private-refresh"}
	f.keepSession, f.syncHours, f.session = true, 6, token.encode()
	f.stop = func() { t.Fatal("saved session signed out") }
	f.planOwner = "fixture-owner"
	if _, e = m.saveProtonPlan(t.Context(), "providerRefresh", i, f, ""); e != nil || registrations != 2 || removals != 1 || m.instances[i.Name].Options["profile"] != base.Options["profile"] {
		t.Fatal("refresh changed credentials", e)
	}

	snapshot := m.Snapshot().Instances[0]
	view, _ := json.Marshal(snapshot)
	if !snapshot.PlanSession || snapshot.PlanSyncHours != 6 || strings.Contains(string(view), token.RefreshToken) || strings.Contains(string(view), token.AccessToken) || f.stop != nil || f.session != "" {
		t.Fatal("retained session exposed or not saved")
	}
	next, _, e = wgPlanExit(m.instances[i.Name], nil)
	if e != nil || next.Options["planSession"] != "" {
		t.Fatal("session copied to dynamic exit", e)
	}
	loggedOut := false
	m.SetProviderCatalogClient(&http.Client{Transport: transferStub(func(r *http.Request) (*http.Response, error) {
		if r.Header.Get("Authorization") != "Bearer "+token.AccessToken || r.Header.Get("X-Pm-Uid") != token.UID {
			t.Fatal("wrong session")
		}
		body := `{"Code":1000}`
		switch r.Method + " " + r.URL.Path {
		case "GET /vpn/v2":
			body = `{"Code":1000,"VPN":{"Name":"fixture-owner","Status":1,"MaxTier":2}}`
		case "DELETE /auth":
			loggedOut = true
		default:
			t.Fatal("unexpected sign-out request")
		}
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(body))}, nil
	})})
	if e = m.PlanAction(t.Context(), "planLogout", snapshot.Instance, 0, nil); e != nil || !loggedOut || m.Snapshot().Instances[0].PlanSession || m.instances[i.Name].Options["plan"] != plan {
		t.Fatal("logout failed or removed plan", e)
	}
}
