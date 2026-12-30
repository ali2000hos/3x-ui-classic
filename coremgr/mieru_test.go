package coremgr

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestMieru(t *testing.T) {
	if len(mieruReleases("mita", "linux", "armv7")) != 0 || len(mieruReleases("mieru", "linux", "amd64")) != 2 {
		t.Fatal("release selection")
	}
	u := TrustTunnelUser{Username: "user@demo", Password: strings.Repeat("a", 13) + "@?/&"}
	l, e := url.Parse(MieruLink("::1", 1234, "UDP", u))
	if e != nil || l.Hostname() != "::1" || l.User.Username() != u.Username || l.Query().Get("protocol") != "UDP" {
		t.Fatal("profile")
	}
	for _, key := range []string{"", "x", strings.Repeat("x", 65)} {
		u.Password = key
		if MieruAccount(u) {
			t.Fatal("invalid password")
		}
	}
	if matchesServer(Instance{Kind: MieruServer, Name: ServerName(1)}) {
		t.Fatal("cross-kind name")
	}
}

func TestMieruSharesPortAcrossTransports(t *testing.T) {
	server := func(id int, protocol string) Instance {
		return Instance{Kind: MieruServer, Name: MieruName(id), Version: drivers[MieruServer].Releases[0].Version, Port: 23456, Options: map[string]string{
			"protocol": protocol, "address": "vpn.example.org", "users": `[{"username":"a","password":"` + strings.Repeat("a", 14) + `"}]`}}
	}
	m := &Manager{instances: map[string]Instance{MieruName(1): server(1, "TCP")}}
	if err := m.validate(server(2, "UDP")); err != nil {
		t.Error("TCP and UDP on one port number:", err)
	}
	if m.validate(server(2, "TCP")) == nil {
		t.Error("two TCP servers on one port")
	}
}

// Runs without the official archives.
func TestPublicRelay(t *testing.T) {
	for ip, want := range map[string]bool{"1.1.1.1": true, "2606:4700::1111": true, "64:ff9b::101:101": true, "127.0.0.1": false, "::1": false, "::ffff:127.0.0.1": false, "::7f00:1": false,
		"0.0.0.0": false, "10.1.2.3": false, "100.64.0.1": false, "169.254.169.254": false, "64:ff9b::a9fe:a9fe": false, "fd00:ec2::254": false, "fe80::1%eth0": false, "224.0.0.1": false, "255.255.255.255": false} {
		if publicAddr(netip.MustParseAddr(ip)) != want {
			t.Error(ip)
		}
	}
	port, secret, stop, e := publicRelay()
	if e != nil {
		t.Fatal(e)
	}
	origin := httptest.NewServer(http.NotFoundHandler())
	defer origin.Close()
	web, echo := uint16(origin.Listener.Addr().(*net.TCPAddr).Port), udpEcho(t)
	open := func(secret string, command byte, target []byte) (net.Conn, []byte) {
		c, e := net.Dial("tcp", "127.0.0.1:"+strconv.Itoa(port))
		if e != nil {
			t.Fatal(e)
		}
		t.Cleanup(func() { c.Close() })
		c.SetDeadline(time.Now().Add(5 * time.Second))
		login := append([]byte{5, 1, 2, 1, byte(len(relayUser))}, relayUser...)
		c.Write(append(append(login, byte(len(secret))), secret...))
		var auth [4]byte
		if _, e = io.ReadFull(c, auth[:]); e != nil || auth[3] != 0 {
			return c, auth[:]
		}
		c.Write(append([]byte{5, command, 0}, target...))
		var reply [10]byte
		if _, e = io.ReadFull(c, reply[:]); e != nil {
			t.Fatal(e)
		}
		return c, reply[:]
	}
	if _, r := open(strings.Repeat("x", len(secret)), 1, socksIP("127.0.0.1", web)); r[3] != 1 {
		t.Fatal("wrong secret accepted")
	}
	for _, target := range [][]byte{socksIP("127.0.0.1", web), socksName("localhost", web), socksName("127.0.0.1", web), socksIP("169.254.169.254", 80)} {
		if _, r := open(secret, 1, target); r[1] != 2 {
			t.Error("reached", target, r[1])
		}
	}
	datagram := func(name string) []byte {
		_, r := open(secret, 3, socksIP("0.0.0.0", 0))
		if r[1] != 0 {
			t.Fatal("association", r[1])
		}
		return socksDatagram(t, binary.BigEndian.Uint16(r[8:]), append(append([]byte{0, 0, 0}, socksName(name, echo)...), "x"...))
	}
	if b := datagram("localhost"); len(b) != 0 {
		t.Error("datagram reached loopback")
	}
	stop()
	relayAllowed = func(netip.Addr) bool { return true }
	defer func() { relayAllowed = publicAddr }()
	if port, secret, stop, e = publicRelay(); e != nil {
		t.Fatal(e)
	}
	defer stop()
	c, r := open(secret, 1, socksName("localhost", web))
	if r[1] != 0 {
		t.Fatal("connect", r[1])
	}
	io.WriteString(c, "GET / HTTP/1.0\r\n\r\n")
	if b, e := io.ReadAll(c); e != nil || !bytes.Contains(b, []byte("404")) {
		t.Fatal("transfer", e)
	}
	if b := datagram("127.0.0.1"); !bytes.HasSuffix(b, append(socksName("127.0.0.1", echo), "x"...)) {
		t.Fatal("datagram answer lost the requested name", b)
	}
	stop()
	if _, e := c.Read(make([]byte, 1)); e == nil {
		t.Fatal("stream survived its core")
	}
}

func TestMieruNeedsConfinement(t *testing.T) {
	for _, c := range []struct {
		abi     int
		env     string
		refused bool
	}{{0, "", true}, {3, "false", true}, {3, "true", false}, {4, "", false}} {
		t.Setenv("XUI_MIERU_UNCONFINED", c.env)
		if e := mieruConfined(c.abi); (e != nil) != c.refused {
			t.Errorf("%+v: %v", c, e)
		}
	}
}

func TestMieruPrivateDir(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("Linux only")
	}
	root := t.TempDir()
	dir := filepath.Join(root, "data", MieruName(2))
	if e := os.MkdirAll(dir, 0700); e != nil {
		t.Fatal(e)
	}
	outside := t.TempDir()
	if e := os.Symlink(outside, filepath.Join(dir, "etc")); e != nil {
		t.Fatal(e)
	}
	if _, e := prepareMieru(Instance{Kind: MieruServer}, dir, root); e == nil || !strings.Contains(e.Error(), "unsafe Mieru resolver") {
		t.Fatal(e)
	}
	if e := os.Chmod(dir, 0755); e != nil {
		t.Fatal(e)
	}
	if _, e := prepareMieru(Instance{Kind: MieruClient}, dir, root); e == nil {
		t.Fatal("loose directory")
	}
	if e := os.RemoveAll(dir); e != nil {
		t.Fatal(e)
	}
	if e := os.Symlink(outside, dir); e != nil {
		t.Fatal(e)
	}
	victim := filepath.Join(outside, "mieru.json")
	if e := os.WriteFile(victim, nil, 0600); e != nil {
		t.Fatal(e)
	}
	m, e := New(root)
	if e != nil {
		t.Fatal(e)
	}
	defer m.Close()
	if e = m.SyncServer(Instance{Kind: MieruServer, Name: MieruName(2)}, false); e == nil {
		t.Fatal("symlinked directory")
	}
	if _, e = os.Stat(victim); e != nil {
		t.Fatal(e)
	}
}

func mieruManager(t *testing.T) *Manager {
	t.Helper()
	archives := os.Getenv("MIERU_TEST_ARCHIVES")
	if archives == "" || runtime.GOOS != "linux" || len(drivers[MieruServer].Releases) == 0 {
		t.Skip("requires official Linux client and server archives")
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
	m, e := New(t.TempDir())
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(m.Close)
	for _, k := range []string{MieruServer, MieruClient} {
		for _, r := range drivers[k].Releases {
			b, e := os.ReadFile(filepath.Join(archives, filepath.Base(r.URL)))
			if e != nil {
				t.Fatal(e)
			}
			if e = m.Install(t.Context(), k, r.Version, &http.Client{Transport: testArchive(b)}, false); e != nil {
				t.Fatal(e)
			}
		}
	}
	return m
}

// socksRequest sends one request through a client and returns the reply code and port.
func socksRequest(t *testing.T, client Instance, command byte, target ...byte) (net.Conn, byte, uint16) {
	t.Helper()
	c, e := net.Dial("tcp", addr(client))
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { c.Close() })
	c.SetDeadline(time.Now().Add(10 * time.Second))
	c.Write([]byte{5, 1, 0})
	var reply [10]byte
	if _, e = io.ReadFull(c, reply[:2]); e != nil {
		t.Fatal(e)
	}
	c.Write(append([]byte{5, command, 0}, target...))
	if _, e = io.ReadFull(c, reply[:]); e != nil {
		t.Fatal(e)
	}
	return c, reply[1], binary.BigEndian.Uint16(reply[8:])
}

func socksDatagram(t *testing.T, port uint16, packet []byte) []byte {
	t.Helper()
	c, e := net.Dial("udp4", "127.0.0.1:"+strconv.Itoa(int(port)))
	if e != nil {
		t.Fatal(e)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(time.Second))
	c.Write(packet)
	b := make([]byte, 4096)
	n, _ := c.Read(b)
	return b[:n]
}

func udpEcho(t *testing.T) uint16 {
	t.Helper()
	echo, e := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { echo.Close() })
	go func() {
		b := make([]byte, 65535)
		for {
			n, from, e := echo.ReadFromUDPAddrPort(b)
			if e != nil {
				return
			}
			echo.WriteToUDPAddrPort(b[:n], from)
		}
	}()
	return uint16(echo.LocalAddr().(*net.UDPAddr).Port)
}

func socksName(name string, port uint16) []byte {
	return binary.BigEndian.AppendUint16(append([]byte{3, byte(len(name))}, name...), port)
}

func socksIP(ip string, port uint16) []byte {
	a := netip.MustParseAddr(ip)
	kind := byte(1)
	if a.Is6() {
		kind = 4
	}
	return binary.BigEndian.AppendUint16(append([]byte{kind}, a.AsSlice()...), port)
}

// The production policy, against the official server.
func TestMieruPrivateTargets(t *testing.T) {
	m := mieruManager(t)
	u := TrustTunnelUser{Username: "tester", Password: strings.Repeat("a", 19)}
	users, _ := json.Marshal([]TrustTunnelUser{u})
	origin := httptest.NewServer(http.NotFoundHandler())
	defer origin.Close()
	port := uint16(origin.Listener.Addr().(*net.TCPAddr).Port)
	echo := udpEcho(t)
	for _, version := range []string{"v3.41.0", "v3.40.0"} {
		server := Instance{Kind: MieruServer, Name: MieruName(1), Version: version, Port: 19076, Enabled: true, Options: map[string]string{"protocol": "TCP", "users": string(users), "address": "127.0.0.1"}}
		if e := m.SyncServer(server, false); e != nil {
			t.Fatal(e)
		}
		client := Instance{Kind: MieruClient, Name: "testclient", Port: 19077, Version: version, Options: map[string]string{"protocol": "TCP", "address": "127.0.0.1:19076", "username": u.Username, "password": u.Password}}
		for _, a := range []string{"create", "start"} {
			if _, e := m.Action(a, client); e != nil {
				t.Fatal(a, e)
			}
		}
		trustWait(t, func() bool { return drivers[MieruClient].Ready(client) })
		// localtest resolves through the hosts file, which only the panel can read.
		for _, target := range [][]byte{socksIP("127.0.0.1", port), socksIP("0.0.0.0", port), socksIP("::ffff:127.0.0.1", port), socksIP("169.254.169.254", 80), socksName("localtest", port), socksName("169.254.169.254", 80)} {
			if _, code, _ := socksRequest(t, client, 1, target...); code != 2 {
				t.Errorf("%s: target %v answered %d", version, target, code)
			}
		}
		// mita dials an empty name itself, past its egress rules. Only the kernel can refuse that.
		if landlockABI() >= 4 {
			c, code, _ := socksRequest(t, client, 1, socksName("", port)...)
			io.WriteString(c, "GET / HTTP/1.0\r\n\r\n")
			if b, _ := io.ReadAll(c); code == 0 || bytes.Contains(b, []byte("404")) {
				t.Errorf("%s: an empty name reached loopback: %d %q", version, code, b)
			}
		}
		_, code, relay := socksRequest(t, client, 3, socksIP("0.0.0.0", 0)...)
		if code != 0 {
			t.Fatal("UDP association", code)
		}
		for _, target := range [][]byte{socksIP("127.0.0.1", echo), socksName("localtest", echo)} {
			if b := socksDatagram(t, relay, append(append([]byte{0, 0, 0}, target...), "x"...)); len(b) != 0 {
				t.Errorf("%s: datagram reached loopback through %v", version, target)
			}
		}
		for _, a := range []string{"stop", "delete"} {
			if _, e := m.Action(a, client); e != nil {
				t.Fatal(a, e)
			}
		}
	}
}

func TestMieruTransfer(t *testing.T) {
	// Production denies loopback. Grant it only inside this isolated test namespace.
	relayAllowed = func(netip.Addr) bool { return true }
	t.Cleanup(func() { relayAllowed = publicAddr })
	m := mieruManager(t)
	orig := drivers[MieruServer]
	d := orig
	d.Prepare = func(i Instance, dir, bin string) (Launch, error) {
		spec, e := orig.Prepare(i, dir, bin)
		if e != nil {
			return spec, e
		}
		path := filepath.Join(dir, "mieru.json")
		data, e := os.ReadFile(path)
		if e != nil {
			return spec, e
		}
		return spec, os.WriteFile(path, bytes.ReplaceAll(data, []byte(`{"name":`), []byte(`{"allowLoopbackIP":true,"name":`)), 0600)
	}
	drivers[MieruServer] = d
	defer func() { drivers[MieruServer] = orig }()
	u := TrustTunnelUser{Username: "tester", Password: strings.Repeat("a", 19)}
	users, _ := json.Marshal([]TrustTunnelUser{u, {Username: "idle", Password: strings.Repeat("b", 19)}})
	echo := udpEcho(t)
	body := strings.Repeat("ok", 8192)
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { io.WriteString(w, body) }))
	defer origin.Close()
	for _, proto := range []string{"TCP", "UDP"} {
		server := Instance{Kind: MieruServer, Name: MieruName(1), Version: "v3.41.0", Port: 19076, Enabled: true, Options: map[string]string{"protocol": proto, "users": string(users), "address": "127.0.0.1"}}
		if e := m.SyncServer(server, false); e != nil {
			t.Fatal(e)
		}
		client := Instance{Kind: MieruClient, Name: "testclient", Port: 19077, Version: server.Version, Options: map[string]string{"protocol": proto, "address": "127.0.0.1:" + strconv.Itoa(server.Port), "username": u.Username, "password": u.Password}}
		if err := exec.Command(filepath.Join(m.bin(client.Kind, client.Version), "core"), "explain", "config", MieruLink("127.0.0.1", server.Port, proto, u)).Run(); err != nil {
			t.Fatal("link", err)
		}
		action := func(a string) {
			t.Helper()
			if _, e := m.Action(a, client); e != nil {
				t.Fatal(a, e)
			}
		}
		action("create")
		action("start")
		transfer := func() {
			trustWait(t, func() bool { return drivers[MieruClient].Ready(client) })
			proxy, _ := url.Parse("socks5://" + addr(client))
			h := http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{DisableKeepAlives: true, Proxy: http.ProxyURL(proxy)}}
			r, e := h.Get(origin.URL)
			if e != nil {
				t.Fatal(proto, e)
			}
			b, e := io.ReadAll(r.Body)
			r.Body.Close()
			if e != nil || string(b) != body {
				t.Fatal("transfer mismatch", e)
			}
			usage := func() (row TrustTunnelStat) {
				rows, e := m.MieruStats(t.Context(), 1)
				if e != nil {
					t.Fatal(e)
				}
				for _, r := range rows {
					if r.Username == u.Username {
						row = r
					} else if r.Inbound+r.Outbound != 0 {
						t.Fatal("usage billed to another user", rows)
					}
				}
				return
			}
			before := usage()
			if before.Inbound < int64(len(body)) || before.Inbound > int64(len(body))+4096 || before.Outbound <= 0 || before.Outbound >= before.Inbound {
				t.Fatal("accounting", before)
			}
			_, code, relay := socksRequest(t, client, 3, socksIP("0.0.0.0", 0)...)
			if code != 0 {
				t.Fatal("UDP association", code)
			}
			for _, target := range [][]byte{socksIP("127.0.0.1", echo), socksName("127.0.0.1", echo)} {
				packet := append(append([]byte{0, 0, 0}, target...), bytes.Repeat([]byte("d"), 1200)...)
				if !bytes.Equal(socksDatagram(t, relay, packet), packet) {
					t.Fatal("datagram mismatch", proto, server.Version)
				}
				// One association keeps its first client endpoint.
				_, _, relay = socksRequest(t, client, 3, socksIP("0.0.0.0", 0)...)
			}
			after := usage()
			if up, down := after.Outbound-before.Outbound, after.Inbound-before.Inbound; up < 2400 || up > 8192 || down < 2400 || down > 8192 {
				t.Fatal("datagram accounting", up, down)
			}
			t.Log(proto, server.Version, before, after)
		}
		transfer()
		server.Version = "v3.40.0"
		client.Version = server.Version
		if e := m.SyncServer(server, false); e != nil {
			t.Fatal(e)
		}
		action("switch")
		transfer()
		server.Version = "v3.41.0"
		if e := m.SyncServer(server, false); e != nil {
			t.Fatal(e)
		}
		action("rollback")
		transfer()
		server.Enabled = false
		if e := m.SyncServer(server, false); e != nil {
			t.Fatal(e)
		}
		if epoch, _ := m.ServerEpoch(server.Name); epoch != 0 {
			t.Fatal("still running")
		}
		action("stop")
		action("delete")
	}
}
