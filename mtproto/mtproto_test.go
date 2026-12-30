package mtproto

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"io"
	"maps"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mhsanaei/3x-ui/v2/database/model"
	"github.com/mhsanaei/3x-ui/v2/logger"
	"github.com/mhsanaei/3x-ui/v2/xray"

	"github.com/op/go-logging"
)

func TestMain(m *testing.M) {
	logger.InitLogger(logging.CRITICAL)
	os.Exit(m.Run())
}

const secret = "ee00112233445566778899aabbccddeeff6578616d706c652e636f6d"

func TestFromInbound(t *testing.T) {
	inbound := &model.Inbound{Id: 3, Tag: "inbound-443", Port: 443, Protocol: model.MTProto, Settings: `{"clients":[
		{"id":"` + secret + `","email":"a","enable":true},
		{"id":"` + secret + `","email":"off","enable":false},
		{"id":"` + secret + `","email":"spent","enable":true},
		{"id":"not-a-secret","email":"bad","enable":true}]}`}
	inst, ok := FromInbound(inbound, func(email string) bool { return email != "spent" })
	if !ok || len(inst.Secrets) != 1 || inst.Secrets["a"] != secret || inst.SocksPort != 0 {
		t.Fatalf("unexpected instance %+v %v", inst, ok)
	}
	if !inbound.OutsideXray() {
		t.Fatal("a direct inbound must be left out of the core's config")
	}
	text := inst.config(1000, "token", 1001)
	for _, want := range []string{`ip = "0.0.0.0"`, `tls_domain = "example.com"`, alias("a") + " = \"" + secret[2:34] + `"`} {
		if !strings.Contains(text, want) {
			t.Errorf("config is missing %q:\n%s", want, text)
		}
	}
	if strings.Contains(text, "[network]") {
		t.Error("a direct inbound got a proxy")
	}
	if _, ok := FromInbound(inbound, func(string) bool { return false }); ok {
		t.Error("an inbound with nobody to serve must not run")
	}

	inbound.Settings = `{"routeThroughXray":true,"routeXrayPort":2000,"clients":[{"id":"` + secret + `","email":"a","enable":true}]}`
	inst, _ = FromInbound(inbound, func(string) bool { return true })
	if !strings.Contains(inst.config(1000, "token", 1001), `address = "127.0.0.1:2000"`) {
		t.Error("a routed inbound does not use the core")
	}
	bridge := inbound.GenXrayInboundConfig()
	if inbound.OutsideXray() || bridge.Protocol != "socks" || bridge.Port != 2000 || bridge.Tag != "inbound-443" || string(bridge.Listen) != `"127.0.0.1"` {
		t.Errorf("unexpected bridge %+v", bridge)
	}
}

// Telemt closes the listeners of a family that [network] turns off.
func TestPreferIPKeepsTheListener(t *testing.T) {
	for _, listen := range []string{"", "::"} {
		for _, prefer := range []string{"only-ipv4", "only-ipv6"} {
			inst := Instance{Listen: listen, PreferIP: prefer, Secrets: map[string]string{"a": secret}}
			server, upstream, _ := strings.Cut(inst.config(1000, "token", 1001), "[[upstreams]]")
			if strings.Contains(server, "ipv4 = false") || strings.Contains(server, "ipv6 = false") {
				t.Errorf("%q %s closes a listener:\n%s", listen, prefer, server)
			}
			if !strings.Contains(server, `ip = "0.0.0.0"`) || !strings.Contains(upstream, "ipv"+prefer[len(prefer)-1:]+" = true") {
				t.Errorf("%q %s:\n%s%s", listen, prefer, server, upstream)
			}
		}
	}
}

func sampleAndCollect(m *Manager) ([]*xray.ClientTraffic, []*xray.Traffic) {
	m.Sample()
	return m.Collect()
}

// The accounting of every core waits for Collect.
func TestCollectDoesNotWaitForTelemt(t *testing.T) {
	asked, release := make(chan bool, 10), make(chan bool)
	api := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { asked <- true; <-release }))
	defer api.Close()
	defer close(release)
	address, _ := url.Parse(api.URL)
	port, _ := strconv.Atoi(address.Port())
	m := &Manager{procs: map[int]*managed{}, clients: map[string]*xray.ClientTraffic{"a": {Email: "a", Up: 7}}}
	for id := range 10 {
		m.procs[id] = &managed{metricsPort: port, apiPort: port, last: map[string][2]int64{}}
	}
	done := make(chan bool)
	go func() { m.Sample(); close(done) }()
	<-asked
	start := time.Now()
	clients, _ := m.Collect()
	m.Counts(1)
	if len(clients) != 1 || clients[0].Up != 7 || time.Since(start) > 500*time.Millisecond {
		t.Fatal("waited for a stalled Telemt", clients, time.Since(start))
	}
	<-done
	if time.Since(start) > 5*time.Second {
		t.Fatal("the pass has no limit", time.Since(start))
	}
}

func TestCollect(t *testing.T) {
	stats := func(n string) string {
		return `telemt_user_octets_from_client_total{user="` + alias("a") + `"} ` + n + `
telemt_user_octets_to_client_total{user="` + alias("a") + `"} 20
telemt_user_connections_current{user="` + alias("a") + `"} 2
`
	}
	var size atomic.Value
	size.Store("10")
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/metrics" {
			w.Write([]byte(stats(size.Load().(string))))
			return
		}
		if r.Header.Get("Authorization") != "Bearer token" {
			w.WriteHeader(401)
			return
		}
		w.Write([]byte(`{"data":[{"username":"` + alias("a") + `","active_ips":["1.2.3.4","127.0.0.1"]}]}`))
	}))
	defer api.Close()
	address, _ := url.Parse(api.URL)
	port, _ := strconv.Atoi(address.Port())
	m := &Manager{procs: map[int]*managed{1: {inst: Instance{Tag: "t", Secrets: map[string]string{"a": secret}}, metricsPort: port, apiPort: port, apiToken: "token", last: map[string][2]int64{}}}}

	clients, inbounds := sampleAndCollect(m)
	if len(clients) != 1 || clients[0].Up != 10 || clients[0].Down != 20 || len(inbounds) != 1 || inbounds[0].Up != 10 {
		t.Fatalf("first sample: %v %v", clients, inbounds)
	}
	ips := m.ClientIPs()
	if len(ips["a"]) != 1 || ips["a"]["1.2.3.4"] == 0 {
		t.Fatalf("addresses: %v", ips)
	}
	size.Store("15")
	m.procs[1].inst.SocksPort = 9000
	clients, inbounds = sampleAndCollect(m)
	if len(inbounds) > 0 || m.Counts(1)["a"] != 2 {
		t.Fatal("double counting or incorrect sessions")
	}
	if len(clients) != 1 || clients[0].Up != 5 || clients[0].Down != 0 {
		t.Fatalf("second sample: %v", clients)
	}
}

func TestReconcile(t *testing.T) {
	binary := filepath.Join(t.TempDir(), "telemt")
	if err := os.WriteFile(binary, []byte("#!/bin/sh\nsleep 30\n"), 0o750); err != nil {
		t.Fatal(err)
	}
	m := &Manager{procs: map[int]*managed{}}
	defer m.StopAll()
	inst := Instance{Id: 1, Port: 443, Secrets: map[string]string{"a": secret}}
	m.Reconcile(binary, []Instance{inst})
	first := m.procs[1]
	if first == nil || !first.proc.Running() {
		t.Fatal("not started")
	}
	m.Reconcile(binary, []Instance{inst})
	if m.procs[1] != first {
		t.Fatal("restarted without a change")
	}
	inst.Port = 8443
	m.Reconcile(binary, []Instance{inst})
	if m.procs[1] == first || first.proc.Running() {
		t.Fatal("a new port needs a new process")
	}
	m.Reconcile(binary, nil)
	if len(m.procs) != 0 {
		t.Fatal("not stopped")
	}
	m.StopAll()
	m.Reconcile(binary, []Instance{inst})
	if len(m.procs) != 0 {
		t.Fatal("started after StopAll")
	}
}

// telemtStub answers like Telemt's API and metrics for a stub process.
func telemtStub(t *testing.T, metrics func() string, phase string) int {
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/metrics" {
			io.WriteString(w, metrics())
			return
		}
		io.WriteString(w, `{"data":{"watcher_matches_desired":true,"watcher":{"phase":"`+phase+`"}}}`)
	}))
	t.Cleanup(api.Close)
	address, _ := url.Parse(api.URL)
	port, _ := strconv.Atoi(address.Port())
	return port
}

func TestClientChange(t *testing.T) {
	path := filepath.Join(t.TempDir(), "telemt")
	if err := os.WriteFile(path, []byte("#!/bin/sh\nexec sleep 30\n"), 0o750); err != nil {
		t.Fatal(err)
	}
	user := func(email string, up int) string {
		return fmt.Sprintf("telemt_user_octets_from_client_total{user=%[1]q} %[2]d\ntelemt_user_octets_to_client_total{user=%[1]q} 1\ntelemt_user_connections_current{user=%[1]q} 1\n", alias(email), up)
	}
	var metrics atomic.Value
	metrics.Store("")
	stub := func(m *Manager, phase string) *managed {
		cur := m.procs[1]
		cur.apiPort = telemtStub(t, func() string { return metrics.Load().(string) }, phase)
		cur.metricsPort = cur.apiPort
		return cur
	}
	other := "ee" + strings.Repeat("ab", 16) + hex.EncodeToString([]byte("other.example.org"))
	two := Instance{Id: 1, Tag: "t", Port: 443, Secrets: map[string]string{"a": secret, "b": other}}
	one := two
	one.Secrets, one.Limits, one.IPs = map[string]string{"a": secret}, map[string]int{"a": 3}, map[string]int{"a": 1}

	m := &Manager{procs: map[int]*managed{}}
	defer m.StopAll()
	m.Reconcile(path, []Instance{two})
	first := stub(m, "published")
	m.Reconcile(path, []Instance{one})
	if m.procs[1] != first {
		t.Fatal("removing a client restarted the others")
	}
	text, _ := os.ReadFile(configPath(filepath.Dir(path), 1))
	if strings.Contains(string(text), alias("b")) || !strings.Contains(string(text), alias("a")+" = 3") {
		t.Fatalf("the file still has the old clients:\n%s", text)
	}
	// b was never sampled while it was served
	metrics.Store(user("a", 10) + user("b", 500))
	total := map[string]int64{}
	collect := func() {
		clients, _ := sampleAndCollect(m)
		seen := map[string]bool{}
		for _, c := range clients {
			if seen[c.Email] {
				t.Fatal("the accounting would drop the second entry of", c.Email)
			}
			seen[c.Email] = true
			total[c.Email] += c.Up
		}
	}
	collect()
	if total["a"] != 10 || total["b"] != 500 {
		t.Fatal("lost traffic of a removed client:", total)
	}

	// b comes back to the same process, whose counters went on
	m.Reconcile(path, []Instance{two})
	metrics.Store(user("a", 30) + user("b", 600))
	next := two
	next.Port = 8443
	m.Reconcile(path, []Instance{next})
	if m.procs[1] == first || first.proc.Running() {
		t.Fatal("a new port needs a new process")
	}
	metrics.Store(user("a", 5))
	second := stub(m, "rejected")
	collect()
	if total["a"] != 35 || total["b"] != 600 {
		t.Fatal("lost traffic before a restart:", total)
	}

	metrics.Store("")
	next.Secrets = one.Secrets
	m.Reconcile(path, []Instance{next})
	if m.procs[1] == second || second.proc.Running() {
		t.Fatal("a file Telemt refused must lead to a restart")
	}
	third := stub(m, "published")
	next.Secrets = two.Secrets
	m.Reconcile(path, []Instance{next})
	if m.procs[1] == third {
		t.Fatal("a new cover domain needs a new process")
	}

	last := stub(m, "published")
	metrics.Store(user("a", 100))
	collect()
	metrics.Store("") // Telemt forgets a client after a day without traffic
	collect()
	metrics.Store(user("a", 150))
	collect()
	if total["a"] != 35+100+150 || m.procs[1] != last {
		t.Fatal("a counter that started over was taken for the old one:", total)
	}
}

func TestCleanupAfterStartFailure(t *testing.T) {
	dir := t.TempDir()
	m := &Manager{procs: map[int]*managed{}}
	err := m.ensureLocked(filepath.Join(dir, "missing"), Instance{Id: 1, Port: 443, Secrets: map[string]string{"a": secret}})
	if err == nil {
		t.Fatal("missing binary was started")
	}
	if _, err := os.Stat(configPath(dir, 1)); !os.IsNotExist(err) {
		t.Fatal("left secrets on disk")
	}
}

func TestTelemtBinary(t *testing.T) {
	src := os.Getenv("TELEMT_TEST_BINARY")
	if src == "" {
		t.Skip("set TELEMT_TEST_BINARY to verified executable")
	}
	path := filepath.Join(t.TempDir(), "core")
	if err := os.Symlink(src, path); err != nil {
		t.Fatal(err)
	}
	port, _ := freePort()
	m := &Manager{procs: map[int]*managed{}}
	defer m.StopAll()
	in := Instance{Id: 1, Listen: "127.0.0.1", Port: port, Secrets: map[string]string{"a": secret}, Limits: map[string]int{"a": 2}, IPs: map[string]int{"a": 1}}
	for _, route := range []int{0, 18088} {
		in.SocksPort = route
		m.Reconcile(path, []Instance{in})
		for i := 0; i < 60 && !m.Ready(1); i++ {
			time.Sleep(100 * time.Millisecond)
		}
		if !m.Ready(1) {
			t.Fatalf("API unavailable, running=%v", m.procs[1].proc.Running())
		}
		if _, err := m.procs[1].sample(t.Context(), m.procs[1].names()); err != nil {
			t.Fatal(err)
		}
	}
}

// telemtDC is a SOCKS server that stands in for Telegram: it swallows what it gets
// and reports the family of every address asked for.
func telemtDC(t *testing.T) (int, chan byte) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	families := make(chan byte, 1000)
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				b := make([]byte, 262)
				if _, err := io.ReadFull(c, b[:2]); err != nil {
					return
				}
				io.ReadFull(c, b[:b[1]])
				c.Write([]byte{5, 0})
				if _, err := io.ReadFull(c, b[:4]); err != nil {
					return
				}
				families <- b[3]
				io.ReadFull(c, b[:map[byte]int{1: 6, 4: 18}[b[3]]])
				c.Write([]byte{5, 0, 0, 1, 127, 0, 0, 1, 0, 80})
				io.Copy(io.Discard, c)
			}()
		}
	}()
	return l.Addr().(*net.TCPAddr).Port, families
}

// telemtDial logs a Telegram client in with a FakeTLS secret and returns a function
// that uploads.
func telemtDial(t *testing.T, address, secret string) (net.Conn, func([]byte) error) {
	t.Helper()
	raw, _ := hex.DecodeString(secret)
	key := raw[1:17]
	near, far := net.Pipe()
	go tls.Client(near, &tls.Config{ServerName: string(raw[17:])}).Handshake()
	record := func(r io.Reader) []byte {
		head := make([]byte, 5)
		if _, err := io.ReadFull(r, head); err != nil {
			t.Fatal("no TLS record:", err)
		}
		body := make([]byte, binary.BigEndian.Uint16(head[3:]))
		if _, err := io.ReadFull(r, body); err != nil {
			t.Fatal(err)
		}
		return append(head, body...)
	}
	hello := record(far)
	far.Close()
	clear(hello[11:43])
	mac := hmac.New(sha256.New, key)
	mac.Write(hello)
	digest := mac.Sum(nil)
	binary.LittleEndian.PutUint32(digest[28:], binary.LittleEndian.Uint32(digest[28:])^uint32(time.Now().Unix()))
	copy(hello[11:], digest)
	c, err := net.Dial("tcp", address)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	c.SetDeadline(time.Now().Add(30 * time.Second))
	c.Write(hello)
	for range 3 { // hello, cipher change, first data
		record(c)
	}
	c.Write([]byte{20, 3, 3, 0, 1, 1})
	nonce := make([]byte, 64)
	rand.Read(nonce)
	nonce[0] = 1
	key2 := sha256.Sum256(append(bytes.Clone(nonce[8:40]), key...))
	block, _ := aes.NewCipher(key2[:])
	stream := cipher.NewCTR(block, nonce[40:56])
	plain := bytes.Clone(nonce)
	copy(plain[56:], []byte{0xdd, 0xdd, 0xdd, 0xdd, 2, 0})
	sealed := make([]byte, 64)
	stream.XORKeyStream(sealed, plain)
	copy(nonce[56:], sealed[56:])
	send := func(b []byte) error {
		_, err := c.Write(append([]byte{23, 3, 3, byte(len(b) >> 8), byte(len(b))}, b...))
		return err
	}
	if err := send(nonce); err != nil {
		t.Fatal(err)
	}
	return c, func(b []byte) error {
		out := make([]byte, len(b))
		stream.XORKeyStream(out, b)
		return send(out)
	}
}

func telemtReady(t *testing.T, m *Manager) {
	t.Helper()
	for range 200 {
		if m.Ready(1) {
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatalf("API unavailable, running=%v", m.procs[1].proc.Running())
}

func telemtLink(t *testing.T) string {
	src := os.Getenv("TELEMT_TEST_BINARY")
	if src == "" {
		t.Skip("set TELEMT_TEST_BINARY to verified executable")
	}
	path := filepath.Join(t.TempDir(), "core")
	if err := os.Symlink(src, path); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestTelemtKeepsClientsAndTraffic(t *testing.T) {
	path := telemtLink(t)
	port, _ := freePort()
	socks, _ := telemtDC(t)
	m := &Manager{procs: map[int]*managed{}}
	defer m.StopAll()
	// b has a cover domain of its own, so it leaves the domain list with it
	b := "ee" + strings.Repeat("ab", 16) + hex.EncodeToString([]byte("b.example.org"))
	late := "ee" + strings.Repeat("cd", 16) + secret[34:]
	in := Instance{Id: 1, Listen: "127.0.0.1", Port: port, SocksPort: socks, Secrets: map[string]string{"a": secret, "b": b}}
	for i := range 3000 {
		in.Secrets[fmt.Sprint("idle", i)] = fmt.Sprintf("ee%032x%s", i+1, secret[34:])
	}
	m.Reconcile(path, []Instance{in})
	telemtReady(t, m)
	first := m.procs[1]
	address := fmt.Sprintf("127.0.0.1:%d", port)
	_, sendA := telemtDial(t, address, secret)
	connB, sendB := telemtDial(t, address, b)
	upload := func(send func([]byte) error) {
		t.Helper()
		// one padded intermediate frame
		if err := send(append([]byte{0, 0x20, 0, 0}, make([]byte, 0x2000)...)); err != nil {
			t.Fatal(err)
		}
	}
	upload(sendA)
	upload(sendB)
	time.Sleep(500 * time.Millisecond)

	in.Secrets = maps.Clone(in.Secrets)
	delete(in.Secrets, "b")
	in.Secrets["late"] = late
	in.Limits = map[string]int{"late": 5}
	m.Reconcile(path, []Instance{in})
	if m.procs[1] != first || !first.proc.Running() {
		t.Fatal("a client change restarted Telemt")
	}
	if _, err := io.Copy(io.Discard, connB); err != nil && strings.Contains(err.Error(), "timeout") {
		t.Fatal("a removed client is still connected")
	}
	upload(sendA)
	_, sendLate := telemtDial(t, address, late)
	upload(sendLate)
	time.Sleep(500 * time.Millisecond)
	used := map[string]int64{}
	collect := func() {
		clients, _ := sampleAndCollect(m)
		for _, c := range clients {
			used[c.Email] += c.Up
		}
	}
	collect()
	if used["a"] < 0x4000 || used["b"] < 0x2000 || used["late"] < 0x2000 {
		t.Fatal("traffic lost on a client change:", used)
	}

	for _, line := range logger.GetLogs(10000, "debug") {
		if strings.Contains(line, "tg://") {
			t.Fatal("a client's link is in the panel log")
		}
	}

	before := used["a"]
	upload(sendA)
	time.Sleep(500 * time.Millisecond)
	m.Reconcile("", nil)
	collect()
	if used["a"] < before+0x2000 {
		t.Fatal("traffic before a stop was lost:", used)
	}
}

func TestTelemtAddressFamilies(t *testing.T) {
	for _, tc := range []struct {
		listen, prefer, dial string
		family               byte
	}{
		{"", "only-ipv6", "127.0.0.1", 4},
		{"", "only-ipv4", "127.0.0.1", 1},
		{"", "prefer-ipv6", "127.0.0.1", 4},
		{"", "prefer-ipv4", "127.0.0.1", 1},
		{"", "", "127.0.0.1", 1},
		{"::", "only-ipv4", "::1", 1},
		{"::", "only-ipv6", "127.0.0.1", 4},
		{"::1", "only-ipv4", "::1", 1},
		{"::", "", "::1", 1},
	} {
		t.Run(tc.listen+tc.prefer, func(t *testing.T) {
			t.Parallel()
			path := telemtLink(t)
			port, _ := freePort()
			socks, families := telemtDC(t)
			m := &Manager{procs: map[int]*managed{}}
			defer m.StopAll()
			m.Reconcile(path, []Instance{{Id: 1, Listen: tc.listen, Port: port, PreferIP: tc.prefer, SocksPort: socks, Secrets: map[string]string{"a": secret}}})
			telemtReady(t, m)
			for len(families) > 0 {
				<-families
			}
			telemtDial(t, net.JoinHostPort(tc.dial, strconv.Itoa(port)), secret)
			select {
			case got := <-families:
				if got != tc.family {
					t.Fatalf("Telegram was reached with address type %d, want %d", got, tc.family)
				}
			case <-time.After(10 * time.Second):
				t.Fatal("Telegram was not reached")
			}
		})
	}
}
