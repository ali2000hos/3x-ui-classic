package coremgr

import (
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestProviderChoices(t *testing.T) {
	for _, p := range Providers() {
		for _, method := range p.Methods {
			i := Instance{Kind: p.Kind, Name: "one", Options: map[string]string{"provider": p.ID, "method": method, "mode": method, "country": "de", "city": "fra", "account": "work"}}
			m := Manager{instances: map[string]Instance{}}
			v := vpnChoice{Provider: p.ID, Method: method, Account: "work", Country: "de", City: "fra", Server: "one"}
			raw, _ := json.Marshal(v)
			if m.ValidateVPNRoute(string(raw)) == nil {
				t.Fatal("missing account accepted")
			}
			m.instances[i.Name] = i
			if !VPNRouteUses(string(raw), i) || m.ValidateVPNRoute(string(raw)) != nil {
				t.Fatal(p.ID, method)
			}
			v.Server = ""
			v.Country = ""
			v.City = ""
			b, _ := json.Marshal(v)
			if m.ValidateVPNRoute(string(b)) != nil {
				t.Fatal(p.ID, method)
			}
			for _, key := range []string{"account", "country", "city"} {
				old := i.Options[key]
				i.Options[key] = "other"
				if m.ValidateVPNRoute(string(raw)) == nil {
					t.Fatal("crossed", key)
				}
				i.Options[key] = old
			}
		}
	}
}

func TestProviderRelay(t *testing.T) {
	m := &Manager{instances: map[string]Instance{}, jobs: map[string]*child{}}
	for n, name := range []string{"a", "b", "other"} {
		account := "work"
		if name == "other" {
			account = "different"
		}
		m.instances[name] = Instance{Name: name, Port: connectionResponder(t, byte(n)), Kind: VPN, Options: map[string]string{"provider": "custom", "method": "socks5", "account": account}}
		m.jobs[name] = &child{ready: true, cmd: &exec.Cmd{}, done: make(chan struct{})}
	}
	defer func() { m.mu.Lock(); m.jobs = nil; m.mu.Unlock(); m.Close() }()
	route := func(server string, fail bool) int {
		raw, _ := json.Marshal(vpnChoice{Provider: "custom", Method: "socks5", Account: "work", Server: server, Failover: fail})
		port, tcp, e := m.VPNRoute(string(raw))
		if e != nil || !tcp {
			t.Fatal(e)
		}
		return port
	}
	port, fixed := route("a", true), route("a", false)
	if port != route("a", true) || port == fixed {
		t.Fatal("incorrect route sharing")
	}
	check := func(port, want int) {
		c, e := net.DialTimeout("tcp", addr(Instance{Port: port}), time.Second)
		if e != nil {
			t.Error(e)
			return
		}
		defer c.Close()
		c.SetDeadline(time.Now().Add(4 * time.Second))
		c.Write([]byte{5, 1, 0, 5, 1, 0, 1, 192, 0, 2, 1, 0, 80, 42})
		var res [14]byte
		_, e = io.ReadFull(c, res[:])
		if want == -1 {
			if e == nil {
				t.Error("unexpected fallback")
			}
			return
		}
		if e != nil || int(res[12]) != want || res[13] != 42 {
			t.Error(want, res, e)
		}
	}
	set := func(name string, on bool) { m.mu.Lock(); m.jobs[name].ready = on; m.mu.Unlock() }
	check(port, 0)
	set("a", false)
	check(fixed, -1)
	var group sync.WaitGroup
	for range 64 {
		group.Go(func() { check(port, 1) })
	}
	group.Wait()
	set("b", false)
	check(port, -1)
	set("a", true)
	check(port, 0)
	q := m.VPNQuality()
	for range 100 { // the relay counts the last bytes just after the client has them
		if q["up"] == 66 && q["down"] == 132 {
			break
		}
		time.Sleep(20 * time.Millisecond)
		q = m.VPNQuality()
	}
	if q["up"] != 66 || q["down"] != 132 {
		t.Fatal(q)
	}
	old := time.Now().Add(-time.Hour)
	m.mu.Lock()
	for _, r := range m.vpnRoutes {
		r.asked = old
	}
	m.mu.Unlock()
	fresh := route("b", true)
	m.RetireVPNRoutes(`{"port":` + strconv.Itoa(port) + `}`)
	for p, open := range map[int]bool{port: true, fixed: false, fresh: true} {
		c, e := net.DialTimeout("tcp", addr(Instance{Port: p}), time.Second)
		if e == nil {
			c.Close()
		}
		if (e == nil) != open {
			t.Fatal("relay open:", !open, e)
		}
	}
	if q := m.VPNQuality(); q["up"] != 66 || q["down"] != 132 {
		t.Fatal("traffic of a closed relay lost", q)
	}
}

func TestProviderVerifiedLifecycle(t *testing.T) {
	if os.Getenv("SB_RELEASE") == "" || os.Getenv("SB_PREVIOUS") == "" {
		t.Skip("requires two verified archives")
	}
	m, e := New(t.TempDir())
	if e != nil {
		t.Fatal(e)
	}
	defer m.Close()
	for version, source := range map[string]string{"1.14.12": "SB_RELEASE", "1.14.11": "SB_PREVIOUS"} {
		raw, e := os.ReadFile(os.Getenv(source))
		if e != nil {
			t.Fatal(e)
		}
		if e = m.Install(t.Context(), VPN, version, &http.Client{Transport: testArchive(raw)}, false); e != nil {
			t.Fatal(e)
		}
	}
	secret := vpnTestSecret()
	i := Instance{Kind: VPN, Name: "test24", Version: "1.14.12", Options: map[string]string{"method": "socks5", "provider": "custom", "profile": fmt.Sprintf(`{"server":"127.0.0.1:%d","username":"fixture","password":%q}`, connectionResponder(t, 1), secret)}}
	if _, e = m.Action("create", i); e == nil {
		t.Fatal("missing confirmation")
	}
	if _, e = m.ConfirmedAction("create", i, true); e != nil {
		t.Fatal(e)
	}
	if _, e = m.Action("start", i); e != nil {
		t.Fatal(e)
	}
	state := m.Snapshot()
	data, _ := json.Marshal(state)
	if !state.Instances[0].Ready || strings.Contains(string(data), secret) {
		t.Fatal("readiness or redaction")
	}
	next := state.Instances[0].Instance
	next.Options["profile"] = "invalid"
	if _, e = m.ConfirmedAction("edit", next, true); e == nil || !m.Snapshot().Instances[0].Ready {
		t.Fatal("failed preflight changed live state")
	}
	i.Version = "1.14.11"
	if _, e = m.ConfirmedAction("switch", i, true); e != nil {
		t.Fatal(e)
	}
	if e = m.Install(t.Context(), SingBox, "1.14.12", nil, true); e == nil {
		t.Fatal("removed shared rollback version")
	}
	if _, e = m.ConfirmedAction("rollback", i, true); e != nil {
		t.Fatal(e)
	}
	if x := m.Snapshot().Instances[0]; !x.Ready || x.Version != "1.14.12" {
		t.Fatal("rollback")
	}
}

func TestProviderMonitorSelection(t *testing.T) {
	m := &Manager{instances: map[string]Instance{}, jobs: map[string]*child{}}
	m.connections = &ConnectionManager{m: m}
	c := &m.connections.state
	c.Config.Monitor = true
	v := vpnChoice{Provider: "mullvad", Method: "wireguard", Account: "work", Country: "de", Failover: true}
	r := &vpnRelay{}
	for k, name := range []string{"main", "backup", "foreign"} {
		country := "de"
		if k == 2 {
			country = "nl"
		}
		m.instances[name] = Instance{Name: name, Port: 10000 + k, Kind: VPN, Options: map[string]string{"provider": v.Provider, "account": v.Account, "method": v.Method, "country": country}}
		m.jobs[name] = &child{cmd: &exec.Cmd{}, ready: true, done: make(chan struct{})}
		c.Stats = append(c.Stats, ConnectionStats{Name: name, Score: 50 + 20*k, Healthy: true, generation: m.jobs[name].done})
	}
	check := func(expected string) {
		t.Helper()
		if m.vpnTargetLocked(v, r) != addr(m.instances[expected]) {
			t.Fatal("unexpected target", expected)
		}
	}
	check("backup")
	c.Stats[0].Score = 72
	check("backup")
	c.Stats[1].Healthy = false
	c.Stats[1].History = []bool{false, false}
	check("main")
	c.Stats[1].Healthy = true
	c.Stats[1].Score = 90
	check("backup")
	m.jobs["backup"].done = make(chan struct{})
	check("main")
}

func TestProviderGateway(t *testing.T) {
	i := Instance{Kind: VPN, Port: 12345, Options: map[string]string{"provider": "windscribe", "method": "http"}}
	for _, method := range []string{"http", "socks5"} {
		i.Options["method"] = method
		for _, s := range []string{"127.0.0.1:8888", "127.0.0.1:12345", "10.0.0.1:8888", "localhost:8080"} {
			i.Options["profile"] = fmt.Sprintf(`{"server":%q}`, s)
			_, _, err := providerConfig(i, false)
			if (err == nil) != (s == "127.0.0.1:8888") {
				t.Fatal(method, s, err)
			}
		}
	}
}

func TestVPNAccountIDSelection(t *testing.T) {
	m := Manager{instances: map[string]Instance{}, jobs: map[string]*child{}}
	for n, name := range []string{"main", "backup", "foreign"} {
		id := "first-id"
		if name == "foreign" {
			id = "second-id"
		}
		m.instances[name] = Instance{Name: name, Port: 10000 + n, Kind: VPN, Options: map[string]string{"provider": "nord", "method": "openvpn", "account": "work", "accountID": id}}
		m.jobs[name] = &child{cmd: &exec.Cmd{}, ready: true, done: make(chan struct{})}
	}
	old := `{"provider":"nord","method":"openvpn","account":"work","server":"main","failover":true}`
	auto := `{"provider":"nord","method":"openvpn","account":"first-id","failover":true}`
	if m.ValidateVPNRoute(`{"provider":"nord","method":"openvpn","account":"work"}`) == nil {
		t.Fatal("ambiguous legacy account")
	}
	if !VPNRouteUses(old, m.instances["main"]) || !VPNRouteUses(auto, m.instances["backup"]) || VPNRouteUses(auto, m.instances["foreign"]) {
		t.Fatal("wrong dependency")
	}
	m.jobs["main"].ready = false
	for _, raw := range []string{old, auto} {
		v, e := m.vpnChoiceLocked(raw)
		if e != nil {
			t.Fatal(e)
		}
		r := &vpnRelay{}
		if got := m.vpnTargetLocked(v, r); got != addr(m.instances["backup"]) {
			t.Fatal("wrong backup", got)
		}
		m.instances["backup"].Options["revoked"] = "yes"
		if got := m.vpnTargetLocked(v, r); got != "" {
			t.Fatal("crossed account", got)
		}
		delete(m.instances["backup"].Options, "revoked")
	}
}

func TestVPNDatagramValidation(t *testing.T) {
	for _, b := range [][]byte{nil, {0, 0, 1, 1, 127, 0, 0, 1, 0, 53}, {0, 0, 0, 1}, {0, 0, 0, 3, 0, 0, 80}, {0, 0, 0, 3, 12, 'a', 0, 53}, {0, 0, 0, 4, 0, 0}} {
		if socksDatagramPayload(b) >= 0 {
			t.Fatal("accepted invalid UDP framing")
		}
	}
	if socksDatagramPayload([]byte{0, 0, 0, 3, 1, 'a', 0, 53, 32}) != 1 {
		t.Fatal("domain packet")
	}
	for _, p := range []string{"http", "socks5", "v2ray", "wg-socks", "unknown"} {
		if ProviderUDP("custom", p) {
			t.Fatal("unsafe UDP method", p)
		}
	}
	if ProviderUDP("firefox", "wireguard") || !ProviderUDP("custom", "wireguard") {
		t.Fatal("provider mismatch")
	}
}
