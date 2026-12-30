package coremgr

import (
	"fmt"
	"net/http"
	"strings"
	"testing"

	"github.com/mhsanaei/3x-ui/v2/internal/util/wireguard"
)

func TestDynamicTorGuard(t *testing.T) {
	i := tgTestInstance("wireguard")
	user, pw := vpnTestSecret(), vpnTestSecret()
	i.Options["extra"] = fmt.Sprintf(`{"username":%q,"password":%q}`, user, pw)
	_, key, err := wireguard.GenerateWireguardKeypair()
	if err != nil {
		t.Fatal(err)
	}
	const first, second = "nl.torguard.com", "uk.man.torguard.com"
	catalog := tgTestCatalog + "\n" + `svr:value("uk.man.torguard.com", "Manchester")`
	var hits int
	status := 200
	c := &http.Client{Transport: transferStub(func(r *http.Request) (*http.Response, error) {
		if r.URL.String() == tgWGCatalog {
			if r.Header.Get("Authorization") != "" {
				t.Fatal("credentials in public request")
			}
			return testArchive(catalog).RoundTrip(r)
		}
		hits++
		u, p, ok := r.BasicAuth()
		if !ok || u != user || p != pw || r.URL.Scheme != "https" || r.URL.Port() != "1443" || r.URL.Path != "/api/v1/setup" || r.URL.Hostname() != first && r.URL.Hostname() != second {
			t.Fatal("untrusted request")
		}
		raw := fmt.Sprintf(`{"server_public_key":%q,"client_ipv4":"10.2.3.4/32","vpn_server_address":%q,"vpn_server_port":"51820"}`, key, r.URL.Hostname())
		res, e := testArchive(raw).RoundTrip(r)
		res.StatusCode = status
		return res, e
	})}
	manual, e := ProvisionTorGuard(t.Context(), c, i, first)
	if e != nil || tgDynamicSupported(manual) {
		t.Fatal("default changed", e)
	}
	if _, _, e = tgDynamic(t.Context(), c, manual, nil); e == nil || hits != 1 {
		t.Fatal("unapproved registration")
	}
	base, e := ProvisionTorGuardDynamic(t.Context(), c, i, first)
	if e != nil || !tgDynamicSupported(base) {
		t.Fatal("consent lost", e)
	}
	if _, _, e = tgDynamic(t.Context(), c, base, map[string]bool{second: true}); e == nil || hits != 2 {
		t.Fatal("used skipped relay")
	}
	next, id, e := tgDynamic(t.Context(), c, base, nil)
	if e != nil || id != second || next.Options["extra"] != "" || base.Options["extra"] == "" || !strings.Contains(next.Options["profile"], second) || next.Options["profile"] == base.Options["profile"] {
		t.Fatal("rotation", e)
	}
	status = 429
	for range 2 {
		if _, host, e := tgDynamic(t.Context(), c, base, nil); e == nil || host != "" || strings.Contains(e.Error(), pw) {
			t.Fatal("unsafe registration failure")
		}
	}
	if hits != 4 {
		t.Fatal("registration retry after rate limit")
	}
	config, _, e := providerConfig(base, false)
	if e != nil || strings.Contains(config, pw) || strings.Contains(config, user) {
		t.Fatal("credential handoff", e)
	}
}

func TestTGRegistrationBudget(t *testing.T) {
	user := vpnTestSecret()
	for range 3 {
		done := tgReserve(user)
		if done == nil || tgReserve(user) != nil {
			t.Fatal("parallel registration")
		}
		done(true)
	}
	if tgReserve(user) != nil {
		t.Fatal("automatic registration cap exceeded")
	}
}
