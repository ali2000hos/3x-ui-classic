package coremgr

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/pelletier/go-toml/v2"
)

// trustPair writes a fresh self-signed pair and returns the certificate PEM.
func trustPair(t *testing.T, cert, keyPath string, serial int64) []byte {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	name := "vpn.example.test"
	template := x509.Certificate{SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: name}, DNSNames: []string{name}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, e := x509.CreateCertificate(rand.Reader, &template, &template, &key.PublicKey, key)
	if e != nil {
		t.Fatal(e)
	}
	priv, e := x509.MarshalPKCS8PrivateKey(key)
	if e != nil {
		t.Fatal(e)
	}
	chain := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	if e = os.WriteFile(cert, chain, 0600); e != nil {
		t.Fatal(e)
	}
	if e = os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: priv}), 0600); e != nil {
		t.Fatal(e)
	}
	return chain
}

func trustFixture(t *testing.T) (Instance, Instance) {
	t.Helper()
	dir := t.TempDir()
	name := "vpn.example.test"
	cert, keyPath := filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem")
	chain := trustPair(t, cert, keyPath, 71)
	var ports []int
	for range 3 {
		l, e := net.Listen("tcp", "127.0.0.1:0")
		if e != nil {
			t.Fatal(e)
		}
		defer l.Close()
		ports = append(ports, l.Addr().(*net.TCPAddr).Port)
	}
	token := make([]byte, 24)
	rand.Read(token)
	pass := base64.StdEncoding.EncodeToString(token)
	creds, _ := json.Marshal([]TrustTunnelUser{{Username: "alice", Password: pass, MaxConnections: 1}})
	address := net.JoinHostPort("127.0.0.1", strconv.Itoa(ports[0]))
	return Instance{Name: "inbound-tt-1", Kind: TrustTunnelServer, Version: "v1.3.1", Port: ports[0], Enabled: true, Options: map[string]string{
			"listen": "127.0.0.1", "hostname": name, "address": address, "certificate": cert, "privateKey": keyPath, "protocol": "both", "metricsPort": strconv.Itoa(ports[1]), "users": string(creds)}},
		Instance{Name: "ttclient", Kind: TrustTunnelClient, Version: "v1.3.0", Port: ports[2], Options: map[string]string{
			"hostname": name, "address": address, "username": "alice", "password": pass, "certificate": string(chain), "protocol": "http2"}}
}

func TestTrustTunnelConfig(t *testing.T) {
	for _, arch := range []string{"amd64", "arm64"} {
		for _, kind := range []string{TrustTunnelClient, TrustTunnelServer} {
			pins := trustReleases(kind, "linux", arch)
			if len(pins) == 0 || len(pins[0].SHA256) != 64 || !strings.HasPrefix(pins[0].URL, "https://github.com/TrustTunnel/") {
				t.Fatal("missing verified release")
			}
			if len(trustReleases(kind, "darwin", arch)) != 0 || len(trustReleases(kind, "linux", "386")) != 0 {
				t.Fatal("unsupported build offered")
			}
		}
	}
	for _, arch := range []string{"armv7", "mips", "mipsle"} {
		if len(trustReleases(TrustTunnelClient, "linux", arch)) != 1 || len(trustReleases(TrustTunnelServer, "linux", arch)) != 0 {
			t.Fatal("incorrect client-only pin")
		}
	}
	server, client := trustFixture(t)
	d := t.TempDir()
	if _, e := prepareTrustServer(server, d, ""); e != nil {
		t.Fatal(e)
	}
	if _, e := prepareTrustClient(client, d, ""); e != nil {
		t.Fatal(e)
	}
	for _, f := range []string{"hosts.toml", "vpn.toml", "credentials.toml", "client.toml"} {
		path := filepath.Join(d, f)
		if st, e := os.Stat(path); e != nil || st.Mode().Perm() != 0600 {
			t.Fatal("incorrect file permissions")
		}
		data, e := os.ReadFile(path)
		if e != nil {
			t.Fatal(e)
		}
		var obj map[string]any
		if toml.Unmarshal(data, &obj) != nil {
			t.Fatal("invalid TOML")
		}
		if f == "credentials.toml" && (!bytes.Contains(data, []byte(`username = "alice"`)) || !bytes.Contains(data, []byte("max_http2_conns = 1")) || !bytes.Contains(data, []byte("max_http3_conns = 1"))) {
			t.Fatal("missing account limits or invalid quoting")
		}
		if f == "vpn.toml" && (!bytes.Contains(data, []byte("127.0.0.1:")) || !bytes.Contains(data, []byte("allow_private_network_connections = false"))) {
			t.Fatal("insecure listener")
		}
	}
	p := trustClient(client)
	p.Password += "\"';[test]"
	s, e := p.TOML()
	if e != nil {
		t.Fatal(e)
	}
	var restored struct {
		Password string `toml:"password"`
	}
	if toml.Unmarshal([]byte(s), &restored) != nil || restored.Password != p.Password {
		t.Fatal("profile encoding")
	}
	if link, e := p.Link(); e != nil || !strings.HasPrefix(link, "tt://?AAEC") {
		t.Fatal("missing v2 deep link")
	}
	p.Hostname = "other.example.test"
	if _, e = p.Link(); e == nil {
		t.Fatal("mismatched hostname accepted")
	}
	p.Certificate = ""
	if _, e = p.Link(); e != nil {
		t.Fatal("public CA profile rejected")
	}
	for k, v := range map[string]string{"users": "[]", "hostname": "bad.domain", "certificate": server.Options["privateKey"], "listen": "invalid", "protocol": "http3", "metricsPort": strconv.Itoa(server.Port)} {
		old := server.Options[k]
		server.Options[k] = v
		if ValidateTrustTunnelServer(server) == nil {
			t.Fatalf("invalid %s accepted", k)
		}
		server.Options[k] = old
	}
	u, e := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: server.Port})
	if e != nil {
		t.Fatal(e)
	}
	defer u.Close()
	if trustBind(server) == nil {
		t.Fatal("missed UDP conflict")
	}
	server.Options["protocol"] = "http2"
	if e = trustBind(server); e != nil {
		t.Fatal(e)
	}
}

func TestTrustTunnelReservedNamesAndRevocation(t *testing.T) {
	root := t.TempDir()
	m, err := New(root)
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	name := ServerName(9)
	if _, err := m.Action("create", Instance{Kind: TrustTunnelClient, Name: name}); err == nil || !strings.Contains(err.Error(), "Inbounds") {
		t.Fatal("reserved name accepted")
	}
	for _, bad := range []string{"foo", "../x", ServerName(-1), ServerName(0)} {
		if m.SyncServer(Instance{Kind: TrustTunnelServer, Name: bad}, false) == nil {
			t.Fatal("invalid managed name")
		}
	}
	dir := filepath.Join(root, "data", name)
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(dir, "credentials.toml")
	if err := os.WriteFile(file, []byte("expired"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := m.SyncServer(Instance{Kind: TrustTunnelServer, Name: name}, false); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(file); !os.IsNotExist(err) {
		t.Fatal("old credentials still present")
	}
	for _, bad := range []string{" leading", "trailing ", "a\nb", `a"b`, `a\b`} {
		if (TrustTunnelUser{Username: "user", Password: bad}).Valid() {
			t.Fatal("ambiguous password accepted")
		}
	}
}

func TestTrustTunnelLocalMetrics(t *testing.T) {
	for _, body := range []string{`[{"username":"a","sessions":-1,"inbound":0,"outbound":0}]`, `[{"username":"a","sessions":0,"inbound":0,"outbound":0},{"username":"a","sessions":0,"inbound":0,"outbound":0}]`, `[{"username":"a"}]`, `null`, "redirect"} {
		s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if body == "redirect" {
				http.Redirect(w, r, "/other", http.StatusFound)
				return
			}
			io.WriteString(w, body)
		}))
		_, err := TrustTunnelClients(t.Context(), s.Listener.Addr().(*net.TCPAddr).Port)
		s.Close()
		if err == nil {
			t.Fatal("invalid local response accepted")
		}
	}
}

func trustWait(t *testing.T, f func() bool) {
	t.Helper()
	for range 100 {
		if f() {
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatal("TrustTunnel condition not satisfied")
}

// Optional real binary test. Run only inside a dedicated network-none namespace
// with tt-origin.test mapped to 127.0.0.2. The origin and all state are temporary.
func TestTrustTunnelReload(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("Linux only")
	}
	server, _ := trustFixture(t)
	dir := t.TempDir()
	if _, e := prepareTrustServer(server, dir, ""); e != nil {
		t.Fatal(e)
	}
	// sleep has no SIGHUP handler, so the signal ends it.
	c := &child{cmd: exec.Command("sleep", "60"), done: make(chan struct{}), ready: true}
	if e := c.cmd.Start(); e != nil {
		t.Fatal(e)
	}
	defer c.cmd.Process.Kill()
	go func() { c.cmd.Wait(); close(c.done) }()
	cert, key := server.Options["certificate"], server.Options["privateKey"]
	reloadTrustTLS(server, dir, c)
	trustPair(t, cert, filepath.Join(t.TempDir(), "other.pem"), 72)
	reloadTrustTLS(server, dir, c)
	reloadTrustTLS(server, dir, c)
	time.Sleep(100 * time.Millisecond)
	if !c.alive() || len(c.events) != 1 {
		t.Fatal("signalled without a usable new pair", c.events)
	}
	trustPair(t, cert, key, 73)
	c.ready = false
	reloadTrustTLS(server, dir, c)
	time.Sleep(100 * time.Millisecond)
	if !c.alive() {
		t.Fatal("signalled before the endpoint was ready")
	}
	c.ready = true
	reloadTrustTLS(server, dir, c)
	trustWait(t, func() bool { return !c.alive() })
	if got := c.cmd.ProcessState.String(); got != "signal: hangup" {
		t.Fatal(got)
	}
}

// Production settings with the official endpoint: files renewed in place are
// served without a restart, and names do not lead to private destinations.
func TestTrustTunnelRenewalAndPrivateTargets(t *testing.T) {
	archives := os.Getenv("TRUSTTUNNEL_TEST_ARCHIVES")
	if archives == "" || runtime.GOOS != "linux" || len(drivers[TrustTunnelServer].Releases) == 0 {
		t.Skip("requires official Linux archives")
	}
	if ips, err := net.LookupHost("tt-origin.test"); err != nil || len(ips) != 1 || ips[0] != "127.0.0.2" {
		t.Fatal("missing local fixture host mapping")
	}
	m, e := New(t.TempDir())
	if e != nil {
		t.Fatal(e)
	}
	defer m.Close()
	server, client := trustFixture(t)
	for _, i := range []Instance{server, client} {
		r, e := find(i.Kind, i.Version)
		if e != nil {
			t.Fatal(e)
		}
		archive, e := os.ReadFile(filepath.Join(archives, filepath.Base(r.URL)))
		if e != nil {
			t.Fatal(e)
		}
		if e = m.Install(t.Context(), i.Kind, i.Version, &http.Client{Transport: testArchive(archive)}, false); e != nil {
			t.Fatal(e)
		}
	}
	reconcile := func() {
		t.Helper()
		m.Tick()
		if e := m.SyncServer(server, false); e != nil {
			t.Fatal(e)
		}
	}
	serial := func() int64 {
		conn, e := tls.Dial("tcp", server.Options["address"], &tls.Config{ServerName: server.Options["hostname"], InsecureSkipVerify: true, NextProtos: []string{"h2"}})
		if e != nil {
			return 0
		}
		defer conn.Close()
		return conn.ConnectionState().PeerCertificates[0].SerialNumber.Int64()
	}
	linked := func() bool {
		port, _ := strconv.Atoi(server.Options["metricsPort"])
		rows, _ := TrustTunnelClients(t.Context(), port)
		return len(rows) == 1 && rows[0].Sessions > 0
	}
	reconcile()
	trustWait(t, func() bool { return TrustTunnelReady(server) })
	epoch, _ := m.ServerEpoch(server.Name)
	for _, a := range []string{"create", "start"} {
		if _, e = m.Action(a, client); e != nil {
			t.Fatal(a, e)
		}
	}
	trustWait(t, linked)
	if serial() != 71 {
		t.Fatal("initial certificate")
	}
	trustPair(t, server.Options["certificate"], filepath.Join(t.TempDir(), "other.pem"), 72)
	reconcile()
	time.Sleep(300 * time.Millisecond)
	if serial() != 71 {
		t.Fatal("half-renewed pair disturbed the endpoint")
	}
	chain := trustPair(t, server.Options["certificate"], server.Options["privateKey"], 73)
	reconcile()
	trustWait(t, func() bool { return serial() == 73 })
	if now, _ := m.ServerEpoch(server.Name); now != epoch || !linked() {
		t.Fatal("renewal restarted the endpoint or dropped its session")
	}
	reached := make(chan struct{}, 8)
	origin := httptest.NewUnstartedServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { reached <- struct{}{} }))
	origin.Listener.Close()
	if origin.Listener, e = net.Listen("tcp", "127.0.0.2:0"); e != nil {
		t.Fatal(e)
	}
	origin.Start()
	defer origin.Close()
	port := uint16(origin.Listener.Addr().(*net.TCPAddr).Port)
	udp, e := net.ListenPacket("udp4", net.JoinHostPort("127.0.0.2", strconv.Itoa(int(port))))
	if e != nil {
		t.Fatal(e)
	}
	defer udp.Close()
	// The client pins the new certificate, so a session proves each transport serves it.
	client.Options["certificate"] = string(chain)
	for _, protocol := range []string{"http2", "http3"} {
		client.Options["protocol"] = protocol
		for _, a := range []string{"stop", "edit", "start"} {
			if _, e = m.Action(a, client); e != nil {
				t.Fatal(a, e)
			}
			if a == "stop" {
				trustWait(t, func() bool { return !linked() })
			}
		}
		trustWait(t, linked)
		proxy, _ := url.Parse("socks5://" + addr(client))
		h := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(proxy), DisableKeepAlives: true}, Timeout: 3 * time.Second}
		for _, host := range []string{"tt-origin.test", "127.0.0.2", "169.254.169.254"} {
			started := time.Now()
			if res, e := h.Get(fmt.Sprintf("http://%s:%d/", host, port)); e == nil {
				t.Errorf("%s: %s answered %d", protocol, host, res.StatusCode)
				res.Body.Close()
			} else {
				t.Log(protocol, host, time.Since(started).Round(time.Millisecond), e)
			}
		}
		_, code, relay := socksRequest(t, client, 3, socksIP("0.0.0.0", 0)...)
		if code != 0 {
			t.Fatal("UDP association", code)
		}
		for _, target := range [][]byte{socksIP("127.0.0.2", port), socksName("tt-origin.test", port)} {
			socksDatagram(t, relay, append(append([]byte{0, 0, 0}, target...), "x"...))
		}
	}
	udp.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
	if n, _, e := udp.ReadFrom(make([]byte, 16)); e == nil || len(reached) != 0 {
		t.Fatal("private destination reached", n, len(reached))
	}
	if now, _ := m.ServerEpoch(server.Name); now != epoch {
		t.Fatal("endpoint restarted")
	}
}

func TestTrustTunnelTransfer(t *testing.T) {
	archives := os.Getenv("TRUSTTUNNEL_TEST_ARCHIVES")
	if archives == "" {
		t.Skip("no local release archives")
	}
	if runtime.GOOS != "linux" || runtime.GOARCH != "arm64" && runtime.GOARCH != "amd64" {
		t.Skip("no native server release")
	}
	interfaces, err := net.Interfaces()
	if err != nil {
		t.Fatal(err)
	}
	for _, nic := range interfaces {
		if nic.Flags&net.FlagUp != 0 && nic.Flags&net.FlagLoopback == 0 {
			t.Fatal("test needs isolated loopback only")
		}
	}
	ips, err := net.LookupHost("tt-origin.test")
	if err != nil || len(ips) != 1 || ips[0] != "127.0.0.2" {
		t.Fatal("missing local fixture host mapping")
	}
	// The production policy blocks private destinations. Allow this fixture
	// only during the test, with no external interfaces available.
	original := drivers[TrustTunnelServer]
	modified := original
	modified.Prepare = func(i Instance, dir, bin string) (Launch, error) {
		launch, e := original.Prepare(i, dir, bin)
		if e != nil {
			return launch, e
		}
		path := filepath.Join(dir, "vpn.toml")
		contents, e := os.ReadFile(path)
		if e != nil {
			return launch, e
		}
		return launch, os.WriteFile(path, bytes.Replace(contents, []byte("allow_private_network_connections = false"), []byte("allow_private_network_connections = true"), 1), 0600)
	}
	drivers[TrustTunnelServer] = modified
	defer func() { drivers[TrustTunnelServer] = original }()
	server, client := trustFixture(t)
	root := t.TempDir()
	m, e := New(root)
	if e != nil {
		t.Fatal(e)
	}
	defer m.Close()
	for _, kind := range []string{TrustTunnelServer, TrustTunnelClient} {
		for _, r := range drivers[kind].Releases {
			archive, e := os.ReadFile(filepath.Join(archives, filepath.Base(r.URL)))
			if e != nil {
				t.Fatal(e)
			}
			if e = m.Install(t.Context(), kind, r.Version, &http.Client{Transport: testArchive(archive)}, false); e != nil {
				t.Fatal(e)
			}
		}
	}
	if e = m.SyncServer(server, false); e != nil {
		t.Fatal(e)
	}
	trustWait(t, func() bool { return TrustTunnelReady(server) })
	initial, metrics := m.ServerEpoch(server.Name)
	if initial == 0 || metrics == 0 {
		t.Fatal("missing process epoch")
	}
	if e = m.SyncServer(server, false); e != nil {
		t.Fatal(e)
	}
	if epoch, _ := m.ServerEpoch(server.Name); epoch != initial {
		t.Fatal("unchanged credentials interrupted server")
	}
	action := func(verb string) {
		t.Helper()
		if _, e = m.Action(verb, client); e != nil {
			t.Fatalf("%s: %v", verb, e)
		}
	}
	action("create")
	action("start")
	rows := func() []TrustTunnelStat { data, _ := TrustTunnelClients(t.Context(), metrics); return data }
	linked := func() bool {
		for _, r := range rows() {
			if r.Username == client.Options["username"] && r.Sessions > 0 {
				return true
			}
		}
		return false
	}
	trustWait(t, linked)
	for _, protocol := range []string{"http2", "http3"} {
		client.Options["protocol"] = protocol
		if protocol == "http3" {
			action("edit")
		}
		trustWait(t, linked)
		profile := trustClient(client)
		link, e := profile.Link()
		if e != nil {
			t.Fatal(e)
		}
		cmd := exec.Command(filepath.Join(m.bin(client.Kind, client.Version), "core"), "--export-deeplink", "--config", filepath.Join(root, "data", client.Name, "client.toml"))
		official, e := cmd.Output()
		if e != nil || !strings.HasPrefix(strings.TrimSpace(string(official)), "tt://?") {
			t.Fatal("official client could not parse generated config")
		}
		compareTrustLinks(t, link, strings.TrimSpace(string(official)))
		trustTransfer(t, client, rows)
		trustCheckLimit(t, client, filepath.Join(m.bin(client.Kind, client.Version), "core"))
		trustTransfer(t, client, rows)
	}
	// Changing the account list must end the old authenticated session.
	client.Options["username"] = "bob"
	creds, _ := json.Marshal([]TrustTunnelUser{{Username: "bob", Password: client.Options["password"]}})
	server.Options["users"] = string(creds)
	if e = m.SyncServer(server, false); e != nil {
		t.Fatal(e)
	}
	trustWait(t, func() bool { return TrustTunnelReady(server) })
	next, _ := m.ServerEpoch(server.Name)
	if initial == next {
		t.Fatal("user update did not restart endpoint")
	}
	if r := rows(); len(r) != 1 || r[0].Username != "bob" || r[0].Sessions != 0 {
		t.Fatal("old user or stale counters survived")
	}
	client.Options["protocol"] = "http2"
	action("edit")
	trustWait(t, linked)
	trustTransfer(t, client, rows)
	client.Version = "v1.1.12"
	action("switch")
	trustWait(t, linked)
	trustTransfer(t, client, rows)
	action("rollback")
	trustWait(t, linked)
	trustTransfer(t, client, rows)
	b, _ := json.Marshal(m.Snapshot())
	if bytes.Contains(b, []byte(client.Options["password"])) || bytes.Contains(b, []byte(server.Options["privateKey"])) {
		t.Fatal("sensitive settings in public state")
	}
	for _, item := range []Instance{client, server} {
		if m.Install(t.Context(), item.Kind, item.Version, nil, true) == nil {
			t.Fatal("assigned release removed")
		}
	}
	action("stop")
	action("delete")
	server.Enabled = false
	server.Options["users"] = "[]"
	if e = m.SyncServer(server, false); e != nil {
		t.Fatal(e)
	}
	if _, err := os.Stat(filepath.Join(root, "data", server.Name, "credentials.toml")); !os.IsNotExist(err) {
		t.Fatal("disabled endpoint retained account credentials")
	}
	m.PruneServers(nil)
	for _, kind := range []string{TrustTunnelClient, TrustTunnelServer} {
		for _, pin := range drivers[kind].Releases {
			if e = m.Install(t.Context(), kind, pin.Version, nil, true); e != nil {
				t.Fatal(e)
			}
			if _, e = os.Stat(m.bin(kind, pin.Version)); !os.IsNotExist(e) {
				t.Fatal("release retained after removal")
			}
		}
	}
	if TrustTunnelReady(server) {
		t.Fatal("pruned endpoint still active")
	}
}

func compareTrustLinks(t *testing.T, a, b string) {
	t.Helper()
	fields := func(link string) map[byte][]byte {
		payload, e := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(link, "tt://?"))
		if e != nil {
			t.Fatal("invalid encoded profile")
		}
		out := map[byte][]byte{}
		for len(payload) > 0 {
			if len(payload) < 2 {
				t.Fatal("malformed TLV")
			}
			tag, n := payload[0], int(payload[1])
			payload = payload[2:]
			if n >= 64 {
				if len(payload) == 0 {
					t.Fatal("missing length")
				}
				n = (n&63)<<8 | int(payload[0])
				payload = payload[1:]
			}
			if n > len(payload) {
				t.Fatal("invalid TLV length")
			}
			out[tag] = payload[:n]
			payload = payload[n:]
		}
		return out
	}
	ours, native := fields(a), fields(b)
	tags := []byte{0, 1, 2, 4, 5, 6, 8}
	if len(ours[9]) != 0 {
		tags = append(tags, 9)
	}
	for _, tag := range tags {
		if len(ours[tag]) == 0 || !bytes.Equal(ours[tag], native[tag]) {
			t.Fatalf("native deep link mismatch at tag %d", tag)
		}
	}
}

func trustTransfer(t *testing.T, i Instance, sample func() []TrustTunnelStat) {
	t.Helper()
	data := make([]byte, 256<<10)
	rand.Read(data)
	up := make([]byte, 32<<10)
	rand.Read(up)
	origin := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(io.LimitReader(r.Body, int64(len(up)+1)))
		if !bytes.Equal(up, body) {
			w.WriteHeader(400)
			return
		}
		w.Write(data)
	}))
	origin.Listener.Close()
	var err error
	origin.Listener, err = net.Listen("tcp", "127.0.0.2:0")
	if err != nil {
		t.Fatal(err)
	}
	origin.Start()
	defer origin.Close()
	remote := fmt.Sprintf("http://tt-origin.test:%d/test", origin.Listener.Addr().(*net.TCPAddr).Port)
	proxy, _ := url.Parse("socks5://" + addr(i))
	h := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(proxy), DisableKeepAlives: true}, Timeout: 8 * time.Second}
	counters := func() TrustTunnelStat {
		for _, r := range sample() {
			if r.Username == i.Options["username"] {
				return r
			}
		}
		return TrustTunnelStat{}
	}
	before := counters()
	res, e := h.Post(remote, "application/octet-stream", bytes.NewReader(up))
	if e != nil {
		t.Fatal(e)
	}
	body, e := io.ReadAll(res.Body)
	res.Body.Close()
	if e != nil || res.StatusCode != 200 || !bytes.Equal(data, body) {
		t.Fatal("failed transfer")
	}
	trustWait(t, func() bool {
		after := counters()
		return after.Inbound-before.Inbound >= int64(len(data)) && after.Outbound-before.Outbound >= int64(len(up)) && after.Outbound-before.Outbound < int64(len(data))
	})
	t.Logf("%s verified 32 KiB upload, 256 KiB download and both directional counters", i.Options["protocol"])
}

// A second client with the same account must connect to the TLS endpoint,
// then be refused while the primary client remains connected.
func trustCheckLimit(t *testing.T, client Instance, bin string) {
	t.Helper()
	listener, e := net.Listen("tcp", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	client.Port = listener.Addr().(*net.TCPAddr).Port
	listener.Close()
	dir := t.TempDir()
	launch, e := prepareTrustClient(client, dir, "")
	if e != nil {
		t.Fatal(e)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, bin, launch.Args...)
	cmd.Dir = dir
	var diagnostic bytes.Buffer
	cmd.Stdout = &diagnostic
	cmd.Stderr = &diagnostic
	origin := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(200) }))
	origin.Listener.Close()
	origin.Listener, e = net.Listen("tcp", "127.0.0.2:0")
	if e != nil {
		t.Fatal(e)
	}
	origin.Start()
	defer origin.Close()
	if e = cmd.Start(); e != nil {
		t.Fatal(e)
	}
	remote := fmt.Sprintf("http://tt-origin.test:%d/test", origin.Listener.Addr().(*net.TCPAddr).Port)
	proxy, _ := url.Parse("socks5://" + addr(client))
	h := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(proxy), DisableKeepAlives: true}, Timeout: 2 * time.Second}
	for range 40 {
		if probe(client) {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	// The SOCKS port may become available before the TLS handshake ends.
	time.Sleep(400 * time.Millisecond)
	res, e := h.Get(remote)
	if res != nil {
		res.Body.Close()
	}
	cancel()
	cmd.Wait()
	if !bytes.Contains(diagnostic.Bytes(), []byte("VPN_SS_CONNECTED")) || e == nil {
		t.Fatalf("unexpected second client transport, response received=%v auth refused=%v disconnected=%v", e == nil, bytes.Contains(diagnostic.Bytes(), []byte("Authorization Required")), bytes.Contains(diagnostic.Bytes(), []byte("VPN_SS_DISCONNECTED")))
	}
}
