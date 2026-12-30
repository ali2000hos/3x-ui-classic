package coremgr

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mhsanaei/3x-ui/v2/internal/util/wireguard"
)

// The only persisted server has no peer. A successful transfer must use the
// runtime process and the same registered client key on the selected peer.
func TestDynamicTunnel(t *testing.T) {
	for _, provider := range []string{"mullvad", "surfshark", "windscribe", "proton", "proton-plan", "windscribe-plan", "proton-plan-auto", "windscribe-plan-auto"} {
		t.Run(provider, func(t *testing.T) { testDynamicTunnel(t, provider) })
	}
}
func testDynamicTunnel(t *testing.T, provider string) {
	if os.Getenv("SB_RELEASE") == "" || os.Getenv("MULLVAD_SING_BOX") == "" {
		t.Skip("requires sing-box and verified archive")
	}
	provider, autoMode := strings.CutSuffix(provider, "-auto")
	provider, signed := strings.CutSuffix(provider, "-plan")
	m, e := New(t.TempDir())
	if e != nil {
		t.Fatal(e)
	}
	defer m.Close()
	raw, e := os.ReadFile(os.Getenv("SB_RELEASE"))
	if e != nil {
		t.Fatal(e)
	}
	if e = m.Install(t.Context(), VPN, "1.14.12", &http.Client{Transport: testArchive(raw)}, false); e != nil {
		t.Fatal(e)
	}
	clientKey, clientPub, _ := wireguard.GenerateWireguardKeypair()
	serverKey, serverPub, _ := wireguard.GenerateWireguardKeypair()
	socket := mullvadUDP(t)
	port := socket.LocalAddr().String()
	number := socket.LocalAddr().(*net.UDPAddr).Port
	socket.Close()

	endpoint := map[string]any{"type": "wireguard", "tag": "server", "address": []string{"10.201.0.1/32"}, "listen_port": number, "private_key": serverKey, "peers": []any{map[string]any{"public_key": clientPub, "allowed_ips": []string{"10.201.0.2/32"}}}}
	psk, oldKey, _ := wireguard.GenerateWireguardKeypair()
	if provider == "windscribe" {
		endpoint["peers"].([]any)[0].(map[string]any)["pre_shared_key"] = psk
	}
	rule := map[string]any{"ip_cidr": "192.0.2.22/32", "action": "route", "outbound": "out", "override_address": "127.0.0.1"}
	mullvadBox(t, map[string]any{"endpoints": []any{endpoint}, "outbounds": []any{map[string]string{"type": "direct", "tag": "out"}}, "route": map[string]any{"final": "out", "rules": []any{rule}}})
	profile := fmt.Sprintf("[Interface]\nPrivateKey=%s\nAddress=10.201.0.2/32\n[Peer]\nPublicKey=%s\nAllowedIPs=0.0.0.0/0\nEndpoint=192.0.2.1:51820", clientKey, serverPub)
	var catalog string
	switch provider {
	case "proton":
		catalog = fmt.Sprintf(`[{"Status":1,"Tier":0,"Servers":[{"Status":1,"Domain":"ch.protonvpn.net","EntryIP":"192.0.2.2","X25519PublicKey":%q}]}]`, serverPub)
	case "surfshark":
		catalog = fmt.Sprintf(`[{"connectionName":"test.prod.surfshark.com","pubKey":%q,"countryCode":"DE","location":"Berlin","type":"generic"}]`, serverPub)
	case "windscribe":
		profile += "\nPresharedKey=" + psk
		catalog = fmt.Sprintf(`{"data":[{"loc_type":"normal","status":1,"premium_only":0,"country_code":"US","groups":[{"city":"Example","pro":0,"wg_endpoint":"abc-1-wg.whiskergalaxy.com","wg_pubkey":%q},{"city":"Atlanta","pro":0,"wg_endpoint":"atl-156-wg.whiskergalaxy.com","wg_pubkey":%q,"nodes":[{}]}]}]}`, oldKey, serverPub)
	}
	if catalog != "" {
		profile = strings.Replace(profile, serverPub, oldKey, 1)
	}
	base := Instance{Name: "one", Kind: VPN, Version: "1.14.12", Options: map[string]string{"provider": provider, "method": "wireguard", "profile": profile}}
	if signed {
		raw, _ := json.Marshal([]wgPlanPeer{{RelayLocation{"192.0.2.2", "DE", "Berlin"}, 51820, serverPub}})
		base.Options["plan"] = string(raw)
		_, e = m.savePlan("providerCreate", base, "owner", 1)
	} else {
		_, e = m.ConfirmedAction("create", base, true)
	}
	if e != nil {
		t.Fatal(e)
	}
	if _, e = m.Action("start", base); e != nil {
		t.Fatal(e)
	}
	if !m.Snapshot().Instances[0].DynamicVPN {
		t.Fatal("not eligible")
	}
	m.SetProviderCatalogClient(&http.Client{})
	v := vpnChoice{Account: "one", Provider: provider, Method: "wireguard", Dynamic: true, Anti403: !autoMode, Failover: !autoMode}
	if signed {
		v.Account = m.instances["one"].Options["accountID"]
		catalog = "invalid public catalog"
		route, _ := json.Marshal(v)
		m.mu.Lock()
		v, e = m.vpnChoiceLocked(string(route))
		m.mu.Unlock()
		if e != nil {
			t.Fatal(e)
		}
	}
	if m.ValidateVPNRoute(`{"provider":"mullvad","method":"wireguard","account":"one","dynamic":true,"server":"one"}`) == nil {
		t.Fatal("mixed pin and catalog")
	}
	var builds, probes atomic.Int32
	build := func(_ context.Context, _ *http.Client, i Instance, skip map[string]bool) (Instance, string, error) {
		builds.Add(1)
		if !skip["blocked"] {
			return i, "blocked", nil
		}
		if catalog != "" {
			// Keep the selected key, interface and PSK, redirect only the UDP socket to the controlled peer.
			x, id, e := buildExit(t.Context(), &http.Client{Transport: testArchive(catalog)}, i, skip)
			if e != nil {
				return Instance{}, "", e
			}
			if signed && id != "192.0.2.2" {
				return Instance{}, "", errPlan
			}
			lines := strings.Split(x.Options["profile"], "\n")
			for n, l := range lines {
				if strings.HasPrefix(l, "Endpoint = ") {
					lines[n] = "Endpoint = " + port
				}
			}
			x.Options["profile"] = strings.Join(lines, "\n")
			return x, id, nil
		}
		i.Options["profile"] = strings.Replace(profile, "192.0.2.1:51820", port, 1)
		return i, "local", nil
	}
	r := &vpnRelay{}
	var group sync.WaitGroup
	addresses := make(chan string, 16)
	check := func(_ context.Context, target string, anti bool) bool {
		probes.Add(1)
		return anti == v.Anti403 && target != addr(m.instances["one"])
	}
	for range cap(addresses) {
		group.Go(func() { addresses <- m.dynamicTarget(t.Context(), v, r, build, check) })
	}
	group.Wait()
	close(addresses)
	chosen := <-addresses
	for a := range addresses {
		if a != chosen {
			t.Fatal("unshared target")
		}
	}
	if chosen == "" || probes.Load() != 2 || builds.Load() != 2 {
		t.Fatal("selection", probes.Load(), builds.Load())
	}
	dst := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.Copy(w, r.Body) }))
	defer dst.Close()
	tr := probeTransport(chosen)
	defer tr.CloseIdleConnections()
	c := http.Client{Transport: tr, Timeout: 6 * time.Second}
	payload := strings.Repeat("test", 8192)
	resp, e := c.Post(strings.Replace(dst.URL, "127.0.0.1", "192.0.2.22", 1), "application/octet-stream", strings.NewReader(payload))
	if e != nil {
		t.Fatal(e)
	}
	body, e := io.ReadAll(resp.Body)
	resp.Body.Close()
	if e != nil || string(body) != payload {
		t.Fatal("transfer mismatch", e)
	}
	if len(m.instances) != 1 || m.instances["one"].Options["profile"] != profile {
		t.Fatal("persistent profile changed")
	}
	if catalog != "" {
		return
	}
	proc := m.jobs["one"].exits[true].process
	// Auto uses the actual catalog parser, with a controlled status response.
	auto := v
	auto.Anti403 = false
	auto.Failover = false
	m.SetProviderCatalogClient(&http.Client{Transport: testArchive(fmt.Sprintf(`{"wireguard":{"ipv4_gateway":"10.64.0.1","port_ranges":[[33565,51820]],"relays":[{"hostname":"se-sto-wg-001","location":"se-sto","active":true,"ipv4_addr_in":"192.0.2.1","public_key":%q}]}}`, serverPub))})
	same := func(_ context.Context, s string, anti bool) bool { return !anti && s == addr(m.instances["one"]) }
	if m.dynamicTarget(t.Context(), auto, &vpnRelay{}, buildExit, same) != addr(m.instances["one"]) {
		t.Fatal("catalog Auto did not reuse the existing peer")
	}
	m.jobs["one"].exits[false].until = time.Time{}
	m.Tick()
	if m.jobs["one"].exits[false] != nil || !proc.alive() {
		t.Fatal("idle exit cleanup crossed modes")
	}
	// Stop during catalog lookup must invalidate the result before launch.
	started, release, result := make(chan struct{}), make(chan struct{}), make(chan string, 1)
	go func() {
		result <- m.dynamicTarget(t.Context(), auto, &vpnRelay{}, func(_ context.Context, _ *http.Client, i Instance, _ map[string]bool) (Instance, string, error) {
			close(started)
			<-release
			return i, "stale", nil
		}, same)
	}()
	select {
	case <-started:
	case <-time.After(4 * time.Second):
		t.Fatal("lookup did not start")
	}
	if _, e = m.Action("stop", base); e != nil {
		t.Fatal(e)
	}
	close(release)
	if <-result != "" {
		t.Fatal("stale result after stop")
	}
	if proc.alive() || m.dynamicTarget(t.Context(), v, r, build, check) != "" {
		t.Fatal("still running")
	}
}
