package service

import (
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mhsanaei/3x-ui/v2/coremgr"
	"github.com/mhsanaei/3x-ui/v2/database"
	"github.com/mhsanaei/3x-ui/v2/database/model"
	"github.com/mhsanaei/3x-ui/v2/xray"
)

func trustServiceSettings(t *testing.T, c trustConfig) string {
	t.Helper()
	raw, e := json.Marshal(c)
	if e != nil {
		t.Fatal(e)
	}
	return string(raw)
}
func TestTrustServiceProfiles(t *testing.T) {
	a, b := rand.Text(), rand.Text()
	cfg := trustConfig{Hostname: "vpn.example.test", Address: "127.0.0.1:23456", Protocol: "both", Clients: []model.Client{{Email: "alice", Password: a, Enable: true}, {Email: "bob", Password: b, Enable: true}}}
	in := model.Inbound{Protocol: model.TrustTunnel, Settings: trustServiceSettings(t, cfg)}
	p, e := TrustProfile(&in, "bob")
	if e != nil || p.Username != "bob" || p.Password != b || p.Address != cfg.Address || p.Hostname != cfg.Hostname || p.Protocol != "http2" {
		t.Fatal("wrong client profile")
	}
	if link, e := p.Link(); e != nil || !strings.HasPrefix(link, "tt://") {
		t.Fatal("missing TrustTunnel link")
	}
	if raw, e := p.TOML(); e != nil || !strings.Contains(raw, b) || strings.Contains(raw, a) {
		t.Fatal("wrong TOML credentials")
	}
	if _, e = TrustProfile(&in, "unknown"); e == nil {
		t.Fatal("unknown client")
	}
	in.Protocol = model.VLESS
	if _, e = TrustProfile(&in, "alice"); e == nil {
		t.Fatal("wrong protocol")
	}
	in.Protocol = model.TrustTunnel
	in.Settings = "{"
	if _, e = TrustProfile(&in, "alice"); e == nil {
		t.Fatal("malformed settings")
	}
	for _, limit := range []int{-1, 0, 1, 65535, 65536} {
		cfg.Clients[0].SessionLimit = limit
		if e := checkInboundSettings(model.TrustTunnel, "", trustServiceSettings(t, cfg)); (e == nil) != (limit >= 0 && limit <= 65535) {
			t.Fatalf("session limit %d: %v", limit, e)
		}
	}
	cfg.Clients[0] = cfg.Clients[1]
	if e := validateTrustUsers(trustServiceSettings(t, cfg)); e == nil {
		t.Fatal("duplicate username")
	}
}

func TestTrustServiceDeltas(t *testing.T) {
	s := trustSample{}
	allowed := map[string]bool{"a": true, "b": true}
	row := coremgr.TrustTunnelStat{Username: "a", Sessions: 2, Inbound: 101, Outbound: 5}
	rows := []coremgr.TrustTunnelStat{row, {Username: "a", Outbound: 1234}, {Username: "unknown", Inbound: 123}, {Username: "b", Outbound: -1}}
	assert := func(epoch, up, down int64) {
		t.Helper()
		c, u, d := s.delta(epoch, rows, allowed)
		if u != up || d != down || len(s.counts) != 1 || s.counts["a"] != 2 {
			t.Fatalf("epoch %d: got %d/%d sessions %v", epoch, u, d, s.counts)
		}
		if up+down == 0 {
			if len(c) != 0 {
				t.Fatal("repeat charged")
			}
			return
		}
		if len(c) != 1 || c[0].Email != "a" || c[0].Up != up || c[0].Down != down {
			t.Fatal("wrong subscriber charge")
		}
	}
	assert(1, 5, 101)
	assert(1, 0, 0)
	s.delta(1, nil, allowed)
	if len(s.counts) != 0 {
		t.Fatal("retained stale counts")
	}
	rows[0].Inbound = 111
	assert(1, 0, 10)
	rows[0].Inbound = 3
	rows[0].Outbound = 6
	assert(1, 1, 3)
	assert(2, 6, 3)
}

func trustServiceDB(t *testing.T) {
	t.Helper()
	if e := database.InitDB(filepath.Join(t.TempDir(), "tt.db")); e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { database.CloseDB() })
	trustRuntime.Lock()
	saved, c, i := trustRuntime.state, trustRuntime.clients, trustRuntime.inbounds
	trustRuntime.state, trustRuntime.clients, trustRuntime.inbounds = map[int]*trustSample{}, nil, nil
	trustRuntime.Unlock()
	t.Cleanup(func() {
		trustRuntime.Lock()
		trustRuntime.state, trustRuntime.clients, trustRuntime.inbounds = saved, c, i
		trustRuntime.Unlock()
	})
}

func TestTrustServiceAccountSessionCap(t *testing.T) {
	trustServiceDB(t)
	db := database.GetDB()
	in := model.Inbound{UserId: 1, Tag: "trust-test", Enable: true, Protocol: model.TrustTunnel, Port: 23456, Settings: `{"clients":[{"email":"alice","enable":true}]}`}
	if e := db.Create(&in).Error; e != nil {
		t.Fatal(e)
	}
	tr := xray.ClientTraffic{InboundId: in.Id, Email: "alice", Enable: true, AllTime: 120}
	if e := db.Create(&tr).Error; e != nil {
		t.Fatal(e)
	}
	cmd := AccountCommand{Action: "save", Name: "policy", Enabled: true, SessionLimit: 2, Protocols: string(model.TrustTunnel), Members: []int{tr.Id}}
	if _, e := UpdateAccount(1, cmd); e != nil {
		t.Fatal(e)
	}
	s := &trustSample{}
	trustRuntime.state[in.Id] = s
	for _, n := range []int64{10, 20} {
		clients, u, d := s.delta(1, []coremgr.TrustTunnelStat{{Username: "alice", Sessions: 2, Inbound: n, Outbound: n / 2}}, map[string]bool{"alice": true})
		trustRuntime.clients = append(trustRuntime.clients, clients...)
		trustRuntime.inbounds = append(trustRuntime.inbounds, &xray.Traffic{Tag: in.Tag, IsInbound: true, Up: u, Down: d})
	}
	clients, ins := CollectTrust()
	if len(clients) != 1 || clients[0].Up != 10 || clients[0].Down != 20 {
		t.Fatal("samples were not merged")
	}
	if c, i := CollectTrust(); len(c)+len(i) != 0 {
		t.Fatal("delta collected twice")
	}
	if _, _, e := (&InboundService{}).AddTraffic(ins, clients); e != nil {
		t.Fatal(e)
	}
	if e := db.First(&in, in.Id).Error; e != nil || in.Up != 10 || in.Down != 20 {
		t.Fatalf("inbound counters: %d/%d %v", in.Up, in.Down, e)
	}
	check := func(held bool) {
		t.Helper()
		SyncAccounts()
		views, e := Accounts(1)
		if e != nil || len(views) != 1 || len(views[0].Clients) != 1 || views[0].Used != 30 || views[0].Clients[0].Held != held || views[0].Clients[0].Enabled == held {
			t.Fatalf("expected 30 bytes held=%v, got %+v err=%v", held, views, e)
		}
	}
	trustCounts(in.Id)["alice"] = 100
	check(false)
	s.counts["alice"] = 3
	check(true)
	s.at = time.Now().Add(-time.Minute)
	if trustCounts(in.Id) != nil {
		t.Fatal("stale sessions counted")
	}
	check(true)
	if e := db.Model(&model.AccountPolicy{}).Where("owner=?", 1).Update("pause_until", 0).Error; e != nil {
		t.Fatal(e)
	}
	check(false)
}

func TestTrustDisabledRows(t *testing.T) {
	trustServiceDB(t)
	m, e := coremgr.New(t.TempDir())
	if e != nil {
		t.Fatal(e)
	}
	defer m.Close()
	defer activeCores.Store(activeCores.Swap(&coreRuntime{manager: m}))
	db := database.GetDB()
	settings := `{"version":"v1.0.0","metricsPort":35551,"clients":[{"email":"a","enable":true}]}`
	rows := []*model.Inbound{
		{Tag: "off", Protocol: model.TrustTunnel, Port: 35550, Settings: settings},
		{Tag: "on", Protocol: model.TrustTunnel, Port: 35560, Enable: true, Settings: settings},
		{Tag: "broken", Protocol: model.Mieru, Port: 35570, Settings: "{"},
	}
	for _, in := range rows {
		in.ClientStats = []xray.ClientTraffic{{Email: in.Tag}}
		if e := db.Create(in).Error; e != nil {
			t.Fatal(e)
		}
	}
	got, e := trustRows(m)
	if e != nil || len(got) != 3 || strings.Contains(got[0].Settings, "clients") || len(got[0].ClientStats) != 0 ||
		got[2].Settings != settings || len(got[2].ClientStats) != 1 {
		t.Fatal(got, e)
	}
	for _, version := range []string{"v1.0.0", "v1.0.1"} {
		if e := db.Model(rows[0]).Update("settings", strings.Replace(settings, "v1.0.0", version, 1)).Error; e != nil {
			t.Fatal(e)
		}
		_ = syncTrust(0) // nothing is installed
		found := ""
		for _, i := range m.Snapshot().Instances {
			if i.Name == coremgr.ServerName(rows[0].Id) {
				found = i.Version + i.Options["metricsPort"]
			}
		}
		if found != version+"35551" {
			t.Fatal("reservation of a disabled inbound", found)
		}
	}
}

func TestTrustManagementPortReservation(t *testing.T) {
	trustServiceDB(t)
	in := model.Inbound{UserId: 1, Tag: "trust-test", Protocol: model.TrustTunnel, Port: 35550, Settings: `{"metricsPort":35551}`}
	if e := database.GetDB().Create(&in).Error; e != nil {
		t.Fatal(e)
	}
	for _, test := range []struct {
		id    int
		bits  transportBits
		taken bool
	}{{0, transportTCP, true}, {in.Id, transportTCP, false}, {0, transportUDP, false}} {
		taken, err := (&InboundService{}).checkPortExist(bindAddr{listen: "127.0.0.1"}, 35551, test.id, test.bits)
		if err != nil || taken != test.taken {
			t.Fatal(test, taken, err)
		}
	}
}

type trustServiceArchive string

func (d trustServiceArchive) RoundTrip(req *http.Request) (*http.Response, error) {
	f, e := os.Open(filepath.Join(string(d), filepath.Base(req.URL.Path)))
	if e != nil {
		return nil, e
	}
	return &http.Response{StatusCode: http.StatusOK, Body: f}, nil
}

func TestTrustServiceCheckServer(t *testing.T) {
	m, e := coremgr.New(t.TempDir())
	if e != nil {
		t.Fatal(e)
	}
	defer m.Close()
	prior := activeCores.Swap(&coreRuntime{manager: m})
	defer activeCores.Store(prior)
	cfg := trustConfig{Hostname: "example.com", Address: "127.0.0.1:23456", Protocol: "http2", MetricsPort: 23457, Version: "v1.3.1", Clients: []model.Client{{Email: "alice", Password: rand.Text(), Enable: true, SessionLimit: 2}}}
	in := model.Inbound{UserId: 1, Tag: "trust-test", Enable: true, Protocol: model.TrustTunnel, Port: 23456, Listen: "127.0.0.1"}
	for _, port := range []int{0, 1023, in.Port, 65536} {
		bad := cfg
		bad.MetricsPort = port
		in.Settings = trustServiceSettings(t, bad)
		if checkTrustServer(&in) == nil {
			t.Fatalf("invalid metrics port %d accepted", port)
		}
	}
	bad := cfg
	bad.Address = ""
	in.Settings = trustServiceSettings(t, bad)
	if checkTrustServer(&in) == nil {
		t.Fatal("missing advertised address")
	}
	in.Settings = trustServiceSettings(t, cfg)
	if checkTrustServer(&in) == nil {
		t.Fatal("missing TLS credentials")
	}
	if trustHealth(t.Context(), &in).State != "fail" {
		t.Fatal("inactive endpoint appeared healthy")
	}
	t.Run("verified-archive", func(t *testing.T) {
		dir := os.Getenv("TRUSTTUNNEL_TEST_ARCHIVES")
		if dir == "" {
			t.Skip("set TRUSTTUNNEL_TEST_ARCHIVES to the local release directory")
		}
		trustServiceDB(t)
		if e := m.Install(t.Context(), coremgr.ServerKind, cfg.Version, &http.Client{Transport: trustServiceArchive(dir)}, false); e != nil {
			t.Fatal(e)
		}
		tlsServer := httptest.NewTLSServer(http.NotFoundHandler())
		pair := tlsServer.TLS.Certificates[0]
		key, e := x509.MarshalPKCS8PrivateKey(pair.PrivateKey)
		if e != nil {
			t.Fatal(e)
		}
		cfg.Hostname = tlsServer.Certificate().DNSNames[0]
		in.Port = tlsServer.Listener.Addr().(*net.TCPAddr).Port
		cfg.Address = tlsServer.Listener.Addr().String()
		l, e := net.Listen("tcp", "127.0.0.1:0")
		if e != nil {
			t.Fatal(e)
		}
		defer l.Close()
		cfg.MetricsPort = l.Addr().(*net.TCPAddr).Port
		tlsServer.Close()
		cfg.Certificate = filepath.Join(t.TempDir(), "cert.pem")
		cfg.PrivateKey = filepath.Join(t.TempDir(), "key.pem")
		if e = os.WriteFile(cfg.Certificate, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: pair.Certificate[0]}), 0600); e != nil {
			t.Fatal(e)
		}
		if e = os.WriteFile(cfg.PrivateKey, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: key}), 0600); e != nil {
			t.Fatal(e)
		}
		in.Settings = trustServiceSettings(t, cfg)
		if checkTrustServer(&in) == nil {
			t.Fatal("occupied metrics port")
		}
		l.Close()
		if e = checkTrustServer(&in); e != nil {
			t.Fatal(e)
		}
		db := database.GetDB()
		if e = db.Create(&in).Error; e != nil {
			t.Fatal(e)
		}
		if e = syncTrust(in.Id); e != nil {
			t.Fatal(e)
		}
		name := coremgr.ServerName(in.Id)
		epoch, _ := m.ServerEpoch(name)
		if epoch == 0 {
			t.Fatal("server stopped")
		}
		deadline := time.Now().Add(5 * time.Second)
		for trustHealth(t.Context(), &in).State != "local" {
			if time.Now().After(deadline) {
				t.Fatal("local metrics never became ready")
			}
			time.Sleep(50 * time.Millisecond)
		}
		if e = checkTrustServer(&in); e != nil {
			t.Fatal(e)
		}
		cmd := CoreCommand{Action: "restart", Instance: coremgr.Instance{Name: name}}
		if TrustAction(2, in.Id, cmd) == nil {
			t.Fatal("another owner restarted inbound")
		}
		if e = syncTrust(0); e != nil {
			t.Fatal(e)
		}
		if n, _ := m.ServerEpoch(name); n != epoch {
			t.Fatal("unchanged credentials restarted endpoint")
		}
		if e = db.Create(&xray.ClientTraffic{InboundId: in.Id, Email: "alice", Enable: true, Total: 10, Up: 10}).Error; e != nil {
			t.Fatal(e)
		}
		if e = syncTrust(0); e != nil {
			t.Fatal(e)
		}
		if n, _ := m.ServerEpoch(name); n != 0 {
			t.Fatal("exhausted client retained access")
		}
	})
}
func TestTrustServiceEligible(t *testing.T) {
	now := time.Now()
	cfg := trustConfig{Clients: []model.Client{
		{Email: "active", Enable: true, SessionLimit: 2},
		{Email: "disabled"},
		{Email: "expired", Enable: true, ExpiryTime: now.UnixMilli()},
		{Email: "spent", Enable: true},
		{Email: "inactive", Enable: true},
	}}
	in := model.Inbound{ClientStats: []xray.ClientTraffic{{Email: "spent", Enable: true, Total: 100, Up: 60, Down: 40}, {Email: "inactive", Enable: false}}}
	s := trustSample{counts: map[string]int{"active": 2}}
	if users := s.eligible(in, cfg, now); len(users) != 1 || users[0].Username != "active" || users[0].MaxConnections != 2 {
		t.Fatal("wrong native session cap or eligibility")
	}
	s.counts["active"]++
	if len(s.eligible(in, cfg, now)) != 0 {
		t.Fatal("over-limit client retained")
	}
	s.counts = nil
	if len(s.eligible(in, cfg, now.Add(59*time.Second))) != 0 {
		t.Fatal("pause ended too soon")
	}
	if users := s.eligible(in, cfg, now.Add(time.Minute)); len(users) != 1 || users[0].Username != "active" {
		t.Fatal("client was not restored")
	}
}
func TestTrustServiceCredentials(t *testing.T) {
	for _, bad := range []string{"12345678901", strings.Repeat(" ", 15), " " + rand.Text(), rand.Text() + "\t", rand.Text() + "\u0085", rand.Text() + "\\", rand.Text() + "\""} {
		cfg := trustConfig{Clients: []model.Client{{Email: "u", Password: bad}}}
		if validateTrustUsers(trustServiceSettings(t, cfg)) == nil {
			t.Error("accepted invalid password")
		}
	}
}

// A policy transaction can own the last database connection while asking for
// session counts. Sync must not hold the counts lock while waiting for that DB.
func TestTrustServiceSingleConnection(t *testing.T) {
	trustServiceDB(t)
	m, e := coremgr.New(t.TempDir())
	if e != nil {
		t.Fatal(e)
	}
	defer m.Close()
	prior := activeCores.Swap(&coreRuntime{manager: m})
	defer activeCores.Store(prior)
	pool, e := database.GetDB().DB()
	if e != nil {
		t.Fatal(e)
	}
	pool.SetMaxOpenConns(1)
	tx := database.GetDB().Begin()
	if tx.Error != nil {
		t.Fatal(tx.Error)
	}
	defer tx.Rollback()
	before := pool.Stats().WaitCount
	done := make(chan error, 1)
	go func() { done <- syncTrust(0) }()
	end := time.Now().Add(3 * time.Second)
	for pool.Stats().WaitCount == before {
		if time.Now().After(end) {
			t.Fatal("sync did not request a database connection")
		}
		time.Sleep(time.Millisecond)
	}
	unlocked := trustRuntime.TryLock()
	if unlocked {
		trustRuntime.Unlock()
	}
	tx.Rollback()
	if e = <-done; e != nil {
		t.Fatal(e)
	}
	if !unlocked {
		t.Fatal("session counts locked while waiting for a database connection")
	}
}

func TestMieruService(t *testing.T) {
	cfg := trustConfig{Address: "example.org", Protocol: "UDP", Version: "v3.41.0", Clients: []model.Client{{ID: "test", Password: rand.Text(), Enable: true, Email: "member"}}}
	in := model.Inbound{UserId: 1, Tag: "mieru-test", Protocol: model.Mieru, Port: 26415, Enable: true, Settings: trustServiceSettings(t, cfg)}
	if inboundTransports(&in) != transportUDP || !strings.HasPrefix(MieruShare(&in, "member"), "mierus://") || MieruShare(&in, "other") != "" {
		t.Fatal("Mieru user selection")
	}
	cfg.Clients[0].SessionLimit = 1
	if checkInboundSettings(model.Mieru, "", trustServiceSettings(t, cfg)) == nil {
		t.Fatal("unsupported limit")
	}
	archives := os.Getenv("MIERU_TEST_ARCHIVES")
	if archives == "" {
		t.Skip("requires Mieru release archives")
	}
	ifaces, e := net.Interfaces()
	if e != nil {
		t.Fatal(e)
	}
	for _, nic := range ifaces {
		if nic.Flags&net.FlagUp != 0 && nic.Flags&net.FlagLoopback == 0 {
			t.Fatal("requires network none")
		}
	}
	trustServiceDB(t)
	root, e := os.MkdirTemp("", "mi")
	if e != nil {
		t.Fatal(e)
	}
	defer os.RemoveAll(root)
	m, e := coremgr.New(root)
	if e != nil {
		t.Fatal(e)
	}
	defer m.Close()
	prior := activeCores.Swap(&coreRuntime{manager: m})
	defer activeCores.Store(prior)
	if checkTrustServer(&in) == nil {
		t.Fatal("uninstalled server")
	}
	if e = m.Install(t.Context(), coremgr.MieruServer, cfg.Version, &http.Client{Transport: trustServiceArchive(archives)}, false); e != nil {
		t.Fatal(e)
	}
	users, _ := json.Marshal([]map[string]any{{"id": "test", "email": "member", "password": rand.Text(), "enable": true}})
	in.Settings = `{"address":"example.org","protocol":"UDP","version":"v3.41.0","clients":` + string(users) + "}"
	if _, restart, e := (&InboundService{}).AddInbound(&in); e != nil || restart {
		t.Fatal("add", e, restart)
	}
	if e = syncTrust(in.Id); e != nil {
		t.Fatal(e)
	}
	name := coremgr.MieruName(in.Id)
	epoch, _ := m.ServerEpoch(name)
	if epoch == 0 || ProtocolEvidence(t.Context(), &in).State != "local" {
		t.Fatal("not ready")
	}
	// A process of an inbound that was just disabled needs the clients for its last sample.
	clients := func() bool {
		rows, e := trustRows(m)
		return e == nil && len(rows) == 1 && strings.Contains(rows[0].Settings, "member") && len(rows[0].ClientStats) == 1
	}
	enable := func(on bool) {
		if e := database.GetDB().Model(&in).Update("enable", on).Error; e != nil {
			t.Fatal(e)
		}
	}
	if enable(false); !clients() {
		t.Fatal("no clients for the last sample")
	}
	if e = syncTrust(0); e != nil || clients() {
		t.Fatal("clients of a stopped inbound", e)
	}
	if epoch, _ = m.ServerEpoch(name); epoch != 0 {
		t.Fatal("disabled inbound runs")
	}
	enable(true)
	if e = syncTrust(in.Id); e != nil {
		t.Fatal(e)
	}
	if TrustAction(2, in.Id, CoreCommand{Action: "restart", Instance: coremgr.Instance{Name: name}}) == nil {
		t.Fatal("wrong owner")
	}
	var tr xray.ClientTraffic
	db := database.GetDB()
	if e = db.Where("email=?", "member").First(&tr).Error; e != nil {
		t.Fatal(e)
	}
	cmd := AccountCommand{Action: "save", Name: "policy", Enabled: true, Quota: 100, Protocols: string(model.Mieru), Members: []int{tr.Id}}
	if _, e = UpdateAccount(1, cmd); e != nil {
		t.Fatal(e)
	}
	if e = db.Model(&tr).Update("all_time", 101).Error; e != nil {
		t.Fatal(e)
	}
	SyncAccounts()
	if epoch, _ = m.ServerEpoch(name); epoch != 0 {
		t.Fatal("quota failed")
	}
	views, e := Accounts(1)
	if e != nil || len(views) != 1 || views[0].Used != 101 {
		t.Fatal("charge", e)
	}
	if _, e = UpdateAccount(1, AccountCommand{ID: views[0].ID, Action: "reset"}); e != nil {
		t.Fatal(e)
	}
	if epoch, _ = m.ServerEpoch(name); epoch == 0 {
		t.Fatal("reset failed")
	}
}
