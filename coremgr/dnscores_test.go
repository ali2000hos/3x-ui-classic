package coremgr

import (
	"context"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mhsanaei/3x-ui/v2/internal/testport"
)

func dnsTestPair(t *testing.T, protocol string) (Instance, Instance) {
	t.Helper()
	const domain = "pair.example"
	a := Instance{Name: "dns-server", Kind: protocol + "-server", Port: 15353, Options: map[string]string{"domain": domain, "targetPort": "29835"}}
	b := Instance{Name: "dns-client", Kind: protocol + "-client", Port: 19876, Options: map[string]string{"domain": domain, "peerPort": "15353"}}
	pin, _ := dnsRelease(a.Kind, "linux", "arm64")
	a.Version = pin.Version
	b.Version = pin.Version
	if protocol == "dnstt" {
		key, e := ecdh.X25519().GenerateKey(rand.Reader)
		if e != nil {
			t.Fatal(e)
		}
		a.Options["privateKey"] = hex.EncodeToString(key.Bytes())
		b.Options["publicKey"] = hex.EncodeToString(key.PublicKey().Bytes())
	} else {
		key, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if e != nil {
			t.Fatal(e)
		}
		cert := &x509.Certificate{SerialNumber: big.NewInt(2), DNSNames: []string{domain}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
		der, e := x509.CreateCertificate(rand.Reader, cert, cert, &key.PublicKey, key)
		if e != nil {
			t.Fatal(e)
		}
		private, e := x509.MarshalPKCS8PrivateKey(key)
		if e != nil {
			t.Fatal(e)
		}
		encode := func(kind string, der []byte) string {
			return base64.StdEncoding.EncodeToString(pem.EncodeToMemory(&pem.Block{Type: kind, Bytes: der}))
		}
		a.Options["certificate"] = encode("CERTIFICATE", der)
		a.Options["privateKey"] = encode("PRIVATE KEY", private)
		a.Options["connections"] = "5"
		b.Options["certificate"] = a.Options["certificate"]
	}
	return a, b
}

func TestDNSCoreRestrictions(t *testing.T) {
	for _, p := range []string{"dnstt", "slipstream"} {
		server, client := dnsTestPair(t, p)
		for _, i := range []Instance{server, client} {
			for _, arch := range []string{"arm64", "amd64"} {
				r, ok := dnsRelease(i.Kind, "linux", arch)
				if !ok || len(r.SHA256) != 64 || r.Version != i.Version {
					t.Fatal("missing verified release")
				}
			}
			if _, ok := dnsRelease(i.Kind, "linux", "386"); ok {
				t.Fatal("unsupported architecture")
			}
			if _, ok := dnsRelease(i.Kind, "darwin", "arm64"); ok {
				t.Fatal("unsupported platform")
			}
			dir := t.TempDir()
			spec, e := prepareDNSCore(i, dir, "")
			if e != nil {
				t.Fatal(e)
			}
			if drivers[i.Kind].Proxy(i) {
				t.Fatal("TCP endpoints are not SOCKS proxies")
			}
			args := strings.Join(spec.Args, "\n")
			if strings.Count(args, "127.0.0.1") != 2 {
				t.Fatal("not loopback")
			}
			if s := i.Options["privateKey"]; s != "" && strings.Contains(args, s) {
				t.Fatal("private key in argv")
			}
			files, _ := os.ReadDir(dir)
			for _, file := range files {
				st, e := file.Info()
				if e != nil || st.Mode().Perm() != 0600 {
					t.Fatal("unsafe credential file")
				}
			}
			for _, bad := range []string{"127.0.0.1", "--help", "a..test", "-a.example", "bad.example\n", "a." + strings.Repeat("x", 64)} {
				i.Options["domain"] = bad
				if validateDNSCore(i) == nil {
					t.Fatal("accepted invalid DNS name")
				}
			}
			i.Options["domain"] = "pair.example"
		}
		server.Options["targetPort"] = "10.2.3.4:53"
		if validateDNSCore(server) == nil {
			t.Fatal("accepted nonlocal backend")
		}
		server.Options["targetPort"] = "3128"
		server.Options["privateKey"] = strings.Repeat("0", 64)
		if validateDNSCore(server) == nil {
			t.Fatal("invalid secret accepted")
		}
		client.Options["peerPort"] = "0"
		if validateDNSCore(client) == nil {
			t.Fatal("invalid peer port accepted")
		}
	}
}

func TestDNSCoreStagingIntegrity(t *testing.T) {
	if _, ok := dnsRelease("dnstt-server", runtime.GOOS, runtime.GOARCH); !ok {
		t.Skip("unsupported")
	}
	dir := t.TempDir()
	m, e := New(dir)
	if e != nil {
		t.Fatal(e)
	}
	defer m.Close()
	if e = os.Mkdir(filepath.Join(dir, "import"), 0700); e != nil {
		t.Fatal(e)
	}
	path := filepath.Join(dir, "import", "dnstt-server-20260501-linux-"+runtime.GOARCH)
	if e = os.WriteFile(path, []byte("invalid"), 0600); e != nil {
		t.Fatal(e)
	}
	if e = m.Install(t.Context(), "dnstt-server", "20260501", nil, false); e == nil {
		t.Fatal("corrupt binary accepted")
	}
}

func TestDNSCoreLocalTransfer(t *testing.T) {
	fixtures := os.Getenv("DNS_CORE_FIXTURES")
	if fixtures == "" {
		t.Skip("set DNS_CORE_FIXTURES to the local release fixture directory")
	}
	for _, p := range []string{"dnstt", "slipstream"} {
		t.Run(p, func(t *testing.T) {
			server, client := dnsTestPair(t, p)
			root := t.TempDir()
			m, e := New(root)
			if e != nil {
				t.Fatal(e)
			}
			defer m.Close()
			dnsTestTransfer(t, m, server, client, func(i Instance) { dnsTestInstall(t, m, fixtures, i) })
		})
	}
}

func dnsTestInstall(t *testing.T, m *Manager, fixtures string, i Instance) {
	t.Helper()
	r, e := find(i.Kind, i.Version)
	if e != nil {
		t.Fatal(e)
	}
	var httpClient *http.Client
	if strings.HasPrefix(i.Kind, "dnstt-") {
		name := i.Kind + "-" + r.Version + "-linux-" + runtime.GOARCH
		file, e := os.ReadFile(filepath.Join(fixtures, name))
		if e != nil {
			t.Fatal(e)
		}
		dir := filepath.Join(m.root, "import")
		if e = os.MkdirAll(dir, 0700); e != nil {
			t.Fatal(e)
		}
		if e = os.WriteFile(filepath.Join(dir, name), file, 0600); e != nil {
			t.Fatal(e)
		}
	} else {
		file, e := os.ReadFile(filepath.Join(fixtures, filepath.Base(r.URL)))
		if e != nil {
			t.Fatal(e)
		}
		httpClient = &http.Client{Transport: testArchive(file)}
	}
	if e = m.Install(t.Context(), i.Kind, r.Version, httpClient, false); e != nil {
		t.Fatal(e)
	}
}

func TestDNSCoreAddresses(t *testing.T) {
	for _, protocol := range []string{"dnstt", "slipstream"} {
		server, client := dnsTestPair(t, protocol)
		for key, i := range map[string]Instance{"listen": server, "peer": client} {
			for _, bad := range []string{"0.0.0.0", "::", "224.0.0.1", "255.255.255.255", "169.254.169.254", "fe80::1%eth0", "::ffff:127.0.0.1", "example.org", "-help", "1.2.3.4:53"} {
				i.Options[key] = bad
				if validateDNSCore(i) == nil {
					t.Errorf("%s accepted %s", key, bad)
				}
			}
			for _, host := range []string{"192.0.2.1", "2001:db8::1"} {
				i.Options[key] = host
				spec, err := prepareDNSCore(i, t.TempDir(), "")
				if err != nil {
					t.Fatal(err)
				}
				args := strings.Join(spec.Args, " ")
				want := net.JoinHostPort(host, "15353")
				if i.Kind == "slipstream-server" {
					want = "--dns-listen-host " + host + " --dns-listen-port 15353"
				}
				if !strings.Contains(args, want) || !strings.Contains(args, "127.0.0.1") {
					t.Errorf("wrong UDP or TCP binding %s", args)
				}
			}
		}
	}
}

// A fixed SOCKS5 destination accepts one account and echoes data without dialing out.
func dnsTestTransfer(t *testing.T, m *Manager, server, client Instance, install func(Instance)) {
	t.Helper()
	echo, e := net.Listen("tcp4", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	defer echo.Close()
	const hello = "\x05\x01\x02"
	const ok = "\x05\x02"
	const connect = "\x05\x01\x00\x01\x7f\x00\x00\x01\x00\x50"
	connected := "\x05\x00" + connect[2:]
	const login = "\x01\x01u\x01"
	const payload = "dns tunnel round trip"
	var bytes atomic.Int64
	read := func(c net.Conn, n int) string {
		b := make([]byte, n)
		if _, err := io.ReadFull(c, b); err != nil {
			return ""
		}
		return string(b)
	}
	serve := func(c net.Conn) {
		defer c.Close()
		c.SetDeadline(time.Now().Add(5 * time.Second))
		if read(c, len(hello)) != hello {
			return
		}
		io.WriteString(c, ok)
		if read(c, len(login)+1) != login+"p" {
			io.WriteString(c, "\x01\x01")
			return
		}
		io.WriteString(c, "\x01\x00")
		if read(c, len(connect)) != connect {
			return
		}
		io.WriteString(c, connected)
		if data := read(c, len(payload)); data != "" {
			bytes.Add(int64(len(data)))
			io.WriteString(c, data)
		}
	}
	go func() {
		for {
			c, err := echo.Accept()
			if err != nil {
				return
			}
			go serve(c)
		}
	}()
	server.Options["targetPort"] = strconv.Itoa(echo.Addr().(*net.TCPAddr).Port)
	if ip := os.Getenv("DNS_CORE_IP"); ip != "" {
		server.Options["listen"] = ip
		client.Options["peer"] = ip
	}
	server.Port, client.Port = testport.UDP(t), testport.TCP(t)
	client.Options["peerPort"] = strconv.Itoa(server.Port)
	action := func(op string, i Instance) {
		t.Helper()
		if _, err := m.ConfirmedAction(op, i, true); err != nil {
			t.Fatal(op, i.Kind, err)
		}
	}
	for _, i := range []Instance{server, client} {
		install(i)
		action("create", i)
		action("start", i)
	}
	secretBytes, _ := json.Marshal(m.Snapshot())
	for _, field := range []string{"privateKey", "sharedKey"} {
		if key := server.Options[field]; key != "" && strings.Contains(string(secretBytes), key) {
			t.Fatal("credential in snapshot")
		}
	}
	probe := func(name string) error {
		ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
		defer cancel()
		_, err := m.TestDNS(ctx, name, "socks5")
		return err
	}
	transfer := func(password string) {
		t.Helper()
		c, err := net.DialTimeout("tcp4", addr(client), time.Second)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		c.SetDeadline(time.Now().Add(5 * time.Second))
		io.WriteString(c, hello)
		if read(c, 2) != ok {
			t.Fatal("method negotiation failed")
		}
		io.WriteString(c, login+password)
		if password != "p" {
			if read(c, 2) != "\x01\x01" {
				t.Fatal("missing access denial")
			}
			return
		}
		if read(c, 2) != "\x01\x00" {
			t.Fatal("login failed")
		}
		io.WriteString(c, connect)
		if read(c, len(connected)) != connected {
			t.Fatal("connect failed")
		}
		io.WriteString(c, payload)
		if read(c, len(payload)) != payload {
			t.Fatal("transfer failed")
		}
	}
	for n := 1; n <= 2; n++ {
		if n == 2 {
			action("stop", server)
			if probe(client.Name) == nil {
				t.Fatal("probe passed with server stopped")
			}
			action("start", server)
			action("restart", client)
		}
		deadline := time.Now().Add(20 * time.Second)
		for {
			m.Tick()
			st := m.Snapshot()
			if len(st.Instances) == 2 && st.Instances[0].Ready && st.Instances[1].Ready && probe(client.Name) == nil {
				break
			}
			if time.Now().After(deadline) {
				for _, s := range st.Instances {
					t.Log(s.Kind, s.Ready, s.Running, s.Events)
				}
				t.Fatal("destination probe failed")
			}
			time.Sleep(100 * time.Millisecond)
		}
		if err := probe(server.Name); err != nil {
			t.Fatal("server pair health", err)
		}
		transfer("x")
		transfer("p")
		if bytes.Load() != int64(n*len(payload)) {
			t.Fatal("wrong protected backend count", bytes.Load())
		}
		for _, s := range m.Snapshot().Instances {
			t.Logf("%s round %d RSS %d CPU %.2f%% destination payload %d", s.Kind, n, s.RSS, s.CPU, bytes.Load())
		}
	}
	for _, i := range []Instance{client, server} {
		action("stop", i)
		action("delete", i)
		if e = m.Install(t.Context(), i.Kind, i.Version, nil, true); e != nil {
			t.Fatal(e)
		}
	}
}
