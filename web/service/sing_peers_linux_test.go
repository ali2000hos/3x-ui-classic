package service

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"hash/crc32"
	"io"
	"maps"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"golang.org/x/net/dns/dnsmessage"
)

func runSingPeer(t *testing.T, body string) {
	t.Helper()
	bin := os.Getenv("SING_BOX_BINARY")
	if bin == "" {
		t.Skip("requires official Linux binary")
	}
	cmd := exec.CommandContext(t.Context(), bin, "run", "-D", t.TempDir(), "-c", "stdin")
	cmd.Stdin = strings.NewReader(body)
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cmd.Process.Kill(); cmd.Wait() })
}

func servicePeer(t *testing.T, addr string, port int, extra map[string]any) {
	t.Helper()
	in, u := singFixture(t, "direct", map[string]any{"network": "tcp", "override_address": addr, "override_port": port}, extra)
	body, err := SingConfig(in, u, uuid.NewString())
	if err != nil {
		t.Fatal(err)
	}
	runSingPeer(t, body)
	deadline := time.Now().Add(5 * time.Second)
	for {
		c, e := net.DialTimeout("tcp", "127.0.0.1:19763", time.Second)
		if e == nil {
			c.Close()
			return
		}
		if time.Now().After(deadline) {
			t.Fatal(e)
		}
		time.Sleep(time.Millisecond * 60)
	}
}

func TestSingServicePeers(t *testing.T) {
	type obj = map[string]any
	t.Run("DERP-STUN-HTTP", func(t *testing.T) {
		cert := singTestTLS(t)
		hit := make(chan string, 1)
		rs := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			select {
			case hit <- r.Header.Get("X-Rule-Test"):
			default:
			}
			io.WriteString(w, `{"version":3,"rules":[{"domain":"example.test"}]}`)
		}))
		defer rs.Close()
		servicePeer(t, "127.0.0.1", 19443, obj{
			"services":     []any{obj{"type": "derp", "tag": "relay", "listen": "127.0.0.1", "listen_port": 19443, "stun": obj{"enabled": true, "listen": "127.0.0.1", "listen_port": 19444}, "tls": cert}},
			"http_clients": []any{obj{"tag": "fetch", "version": 1, "headers": obj{"X-Rule-Test": "scoped"}}},
			"route":        obj{"rule_set": []any{obj{"tag": "sample", "type": "remote", "url": rs.URL + "/rule.json", "format": "source", "http_client": "fetch"}}},
		})
		select {
		case v := <-hit:
			if v != "scoped" {
				t.Fatal("HTTP client header absent")
			}
		case <-time.After(4 * time.Second):
			t.Fatal("no rule set request")
		}
		roots := x509.NewCertPool()
		roots.AppendCertsFromPEM([]byte(cert["certificate"].(string)))
		client := http.Client{Timeout: time.Second * 3, Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots, ServerName: "example.org"}}}
		defer client.CloseIdleConnections()
		resp, e := client.Get("https://127.0.0.1:19880/derp/probe")
		if e != nil {
			t.Fatal(e)
		}
		resp.Body.Close()
		if resp.StatusCode/100 != 2 {
			t.Fatal(resp.Status)
		}
		conn, e := net.Dial("udp", "127.0.0.1:19444")
		if e != nil {
			t.Fatal(e)
		}
		defer conn.Close()
		conn.SetDeadline(time.Now().Add(time.Second * 3))
		// STUN Binding request with Tailscale SOFTWARE and RFC 5389 fingerprint.
		packet := []byte("\x00\x01\x00\x14\x21\x12\xa4\x42abcdefghijkl\x80\x22\x00\x08tailnode")
		packet = binary.BigEndian.AppendUint32(append(packet, 0x80, 0x28, 0, 4), crc32.ChecksumIEEE(packet)^0x5354554e)
		if _, e = conn.Write(packet); e != nil {
			t.Fatal(e)
		}
		var buf [512]byte
		n, e := conn.Read(buf[:])
		if e != nil || n < 32 || binary.BigEndian.Uint16(buf[:]) != 0x101 || !bytes.Equal(packet[4:20], buf[4:20]) {
			t.Fatal("STUN response", n, e)
		}
	})
	t.Run("resolved", func(t *testing.T) {
		if os.Getenv("XUI_PRIVATE_DBUS") != "1" {
			t.Skip("requires dedicated container with dbus-daemon")
		}
		path := filepath.Join(t.TempDir(), "bus")
		addr := "unix:path=" + path
		bus := exec.CommandContext(t.Context(), "dbus-daemon", "--session", "--nofork", "--address="+addr)
		if err := bus.Start(); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { bus.Process.Kill(); bus.Wait() })
		t.Setenv("DBUS_SYSTEM_BUS_ADDRESS", addr)
		for k := 0; k < 50; k++ {
			if _, e := os.Stat(path); e == nil {
				break
			}
			time.Sleep(20 * time.Millisecond)
		}
		servicePeer(t, "127.0.0.1", 19883, obj{
			"services": []any{obj{"type": "resolved", "tag": "local", "listen": "127.0.0.53", "listen_port": 19883}},
			"dns":      obj{"servers": []any{obj{"type": "hosts", "tag": "fixture", "predefined": obj{"private.test": "192.0.2.77"}}}},
		})
		out, e := exec.Command("dbus-send", "--system", "--print-reply", "--dest=org.freedesktop.DBus", "/org/freedesktop/DBus", "org.freedesktop.DBus.NameHasOwner", "string:org.freedesktop.resolve1").CombinedOutput()
		if e != nil || !strings.Contains(string(out), "boolean true") {
			t.Fatal(string(out), e)
		}
		ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
		defer cancel()
		r := net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return new(net.Dialer).DialContext(ctx, network, "127.0.0.53:19883")
		}}
		ips, e := r.LookupHost(ctx, "private.test.")
		if e != nil || len(ips) != 1 || ips[0] != "192.0.2.77" {
			t.Fatal(ips, e)
		}
	})
	t.Run("OpenVPN", func(t *testing.T) {
		site := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "test via VPN") }))
		defer site.Close()
		cert := singTestTLS(t)
		password := uuid.NewString()
		server := obj{"type": "openvpn-server", "tag": "vpn", "listen": "127.0.0.1", "listen_port": 11941, "network": "udp", "address": []string{"10.8.0.1/24"}, "users": []any{obj{"username": "fixture", "password": password}}, "tls": obj{"certificate": cert["certificate"], "key": cert["key"], "verify_client_certificate": "none"}}
		raw, _ := json.Marshal(obj{"endpoints": []any{server}, "outbounds": []any{obj{"type": "direct"}}})
		runSingPeer(t, string(raw))
		client := obj{"type": "openvpn-client", "tag": "vpn", "server": "127.0.0.1", "server_port": 11941, "network": "udp", "username": "fixture", "password": password, "tls": obj{"certificate": cert["certificate"], "remote_certificate_tls": "none"}}
		servicePeer(t, "10.8.0.1", site.Listener.Addr().(*net.TCPAddr).Port, obj{"endpoints": []any{client}, "route": obj{"final": "vpn"}})
		if peerPayload(t, 15*time.Second) != "test via VPN" {
			t.Fatal("unexpected peer payload")
		}
	})
}

func TestSingOcserv(t *testing.T) {
	if os.Getenv("XUI_PRIVATE_OCSERV") != "1" {
		t.Skip("requires ocserv and isolated TUN namespace")
	}
	if _, err := os.Stat("/.dockerenv"); err != nil {
		t.Fatal("requires offline container")
	}
	ifaces, err := net.Interfaces()
	if err != nil {
		t.Fatal(err)
	}
	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp != 0 && iface.Name != "lo" {
			t.Fatal("expected isolated namespace")
		}
	}
	dir := t.TempDir()
	cert := singTestTLS(t)
	password := uuid.NewString()
	write := func(name, content string) {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0600); err != nil {
			t.Fatal(err)
		}
	}
	write("test.crt", cert["certificate"].(string))
	write("test.key", cert["key"].(string))
	passwd := exec.Command("ocpasswd", "-c", dir+"/passwd", "fixture")
	passwd.Stdin = strings.NewReader(password + "\n" + password + "\n")
	if err := passwd.Run(); err != nil {
		t.Fatal(err)
	}
	write("oc.conf", strings.ReplaceAll(`auth = "plain[passwd=DIR/passwd]"
tcp-port = 19445
listen-host = 127.0.0.1
run-as-user = nobody
run-as-group = nogroup
socket-file = /tmp/oc.sock
server-cert = DIR/test.crt
server-key = DIR/test.key
isolate-workers = false
device = vpns
ipv4-network = 192.168.77.0
ipv4-netmask = 255.255.255.0
route = 192.168.77.0/255.255.255.0
ping-leases = false
mtu = 1400
`, "DIR", dir))
	oc := exec.CommandContext(t.Context(), "ocserv", "-f", "-c", dir+"/oc.conf")
	if err := oc.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { oc.Process.Kill(); oc.Wait() })
	site := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, r.RemoteAddr) }))
	site.Listener.Close()
	site.Listener, err = net.Listen("tcp4", "0.0.0.0:0")
	if err != nil {
		t.Fatal(err)
	}
	site.Start()
	defer site.Close()
	time.Sleep(time.Second)
	type obj = map[string]any
	ocClient := obj{"type": "openconnect", "tag": "vpn", "server": "https://127.0.0.1:19445", "flavor": "anyconnect", "username": "fixture", "password": password, "no_udp": true, "tls": obj{"server_name": "example.org", "certificate_authority": cert["certificate"]}}
	servicePeer(t, "192.168.77.1", site.Listener.Addr().(*net.TCPAddr).Port, obj{"endpoints": []any{ocClient}, "route": obj{"final": "vpn"}})

	if !strings.HasPrefix(peerPayload(t, 15*time.Second), "192.168.77.") {
		t.Fatal("unexpected peer payload")
	}
}

func TestSingHeadscale(t *testing.T) {
	if os.Getenv("XUI_PRIVATE_HEADSCALE") != "1" {
		t.Skip("requires private Headscale test server")
	}
	type obj = map[string]any
	if _, e := os.Stat("/.dockerenv"); e != nil {
		t.Fatal("requires offline container")
	}
	dir := t.TempDir()
	conf := filepath.Join(dir, "config.yaml")
	if e := os.WriteFile(conf, []byte(strings.ReplaceAll(`server_url: http://127.0.0.1:18551
listen_addr: 127.0.0.1:18551
noise:
  private_key_path: /tmp/hs/noise.key
prefixes:
  v4: 100.64.0.0/10
  allocation: sequential
derp:
  server:
    enabled: true
    region_id: 999
    region_code: "lab"
    region_name: "lab"
    verify_clients: true
    stun_listen_addr: "127.0.0.1:13478"
    private_key_path: /tmp/hs/derp.key
    automatically_add_embedded_derp_region: true
    ipv4: 127.0.0.1
  urls: []
  paths: []
  auto_update_enabled: false
database:
  type: sqlite
  sqlite:
    path: /tmp/hs/db.sqlite
dns:
  magic_dns: false
  override_local_dns: false
unix_socket: /tmp/hs/server.sock
disable_check_updates: true
`, "/tmp/hs", dir)), 0600); e != nil {
		t.Fatal(e)
	}
	ctl := exec.CommandContext(t.Context(), "/hs/headscale", "-c", conf, "serve")
	if e := ctl.Start(); e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { ctl.Process.Kill(); ctl.Wait() })
	for range 100 {
		if _, e := os.Stat(dir + "/server.sock"); e == nil {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	hs := func(args ...string) []byte {
		b, e := exec.CommandContext(t.Context(), "/hs/headscale", append([]string{"-c", conf, "-o", "json"}, args...)...).Output()
		if e != nil {
			t.Fatal("headscale CLI failed", e)
		}
		return b
	}
	hs("users", "create", "lab")
	var auth struct{ Key string }
	if json.Unmarshal(hs("preauthkeys", "create", "--user", "1", "--reusable"), &auth) != nil || auth.Key == "" {
		t.Fatal("no local key")
	}
	ep := func(name string) obj {
		return obj{"type": "tailscale", "tag": "tail", "control_url": "http://127.0.0.1:18551", "hostname": name, "auth_key": auth.Key}
	}
	peer := ep("lab-peer")
	peer["state_directory"] = "peer-state"
	site := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "peer reached") }))
	defer site.Close()
	raw, _ := json.Marshal(obj{"endpoints": []any{peer}, "outbounds": []any{obj{"type": "direct"}}})
	runSingPeer(t, string(raw))
	wait := func(count int) string {
		for range 24 {
			var nodes []struct {
				IPAddresses []string `json:"ip_addresses"`
				Online      bool
			}
			if json.Unmarshal(hs("nodes", "list"), &nodes) == nil && len(nodes) >= count && nodes[count-1].Online && len(nodes[0].IPAddresses) > 0 {
				return nodes[0].IPAddresses[0]
			}
			time.Sleep(500 * time.Millisecond)
		}
		t.Fatal("registration failed")
		return ""
	}
	ip := wait(1)
	servicePeer(t, ip, site.Listener.Addr().(*net.TCPAddr).Port, obj{"endpoints": []any{ep("lab-client")}, "route": obj{"final": "tail"}})
	wait(2)
	if peerPayload(t, 45*time.Second) != "peer reached" {
		t.Fatal("unexpected peer payload")
	}
}

func TestSingDiscovery(t *testing.T) {
	if os.Getenv("XUI_PRIVATE_EDGE") != "1" {
		t.Skip("requires Docker without external network")
	}
	type obj = map[string]any
	dns, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer dns.Close()
	edge, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer edge.Close()
	done := make(chan bool, 1)
	go func() {
		edge.SetDeadline(time.Now().Add(10 * time.Second))
		c, e := edge.Accept()
		if e != nil {
			done <- false
			return
		}
		defer c.Close()
		c.SetReadDeadline(time.Now().Add(time.Second * 2))
		var first [6]byte
		_, e = io.ReadFull(c, first[:])
		done <- e == nil && first[0] == 22 && first[1] == 3 && first[5] == 1
	}()
	tok, _ := json.Marshal(map[string]string{"a": uuid.NewString(), "t": uuid.NewString(), "s": base64.StdEncoding.EncodeToString([]byte(uuid.NewString()[:32]))})
	in, u := singFixture(t, "cloudflared", obj{"token": base64.StdEncoding.EncodeToString(tok), "protocol": "http2", "ha_connections": 1, "edge_ip_version": 4}, obj{"dns": obj{"servers": []any{obj{"tag": "fixture", "type": "udp", "server": "127.0.0.1", "server_port": dns.LocalAddr().(*net.UDPAddr).Port}}}, "route": obj{"default_domain_resolver": "fixture"}})
	b, err := SingConfig(in, u, uuid.NewString())
	if err != nil {
		t.Fatal(err)
	}
	runSingPeer(t, b)
	srv := false
	for {
		select {
		case ok := <-done:
			if !ok || !srv {
				t.Fatal("missing local edge ClientHello or SRV discovery")
			}
			return
		default:
		}
		dns.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
		var raw [2048]byte
		n, addr, e := dns.ReadFromUDP(raw[:])
		if e != nil {
			continue
		}
		var msg dnsmessage.Message
		if msg.Unpack(raw[:n]) != nil || len(msg.Questions) != 1 {
			t.Fatal("invalid DNS packet")
		}
		q := msg.Questions[0]
		msg.Response = true
		hdr := dnsmessage.ResourceHeader{Name: q.Name, Class: q.Class, Type: q.Type, TTL: 10}
		switch q.Type {
		case dnsmessage.TypeSRV:
			srv = true
			msg.Answers = []dnsmessage.Resource{{Header: hdr, Body: &dnsmessage.SRVResource{Target: dnsmessage.MustNewName("peer.example.test."), Port: uint16(edge.Addr().(*net.TCPAddr).Port)}}}
		case dnsmessage.TypeA:
			msg.Answers = []dnsmessage.Resource{{Header: hdr, Body: &dnsmessage.AResource{A: [4]byte{127, 0, 0, 1}}}}
		}
		answer, e := msg.Pack()
		if e != nil {
			t.Fatal(e)
		}
		if _, e = dns.WriteToUDP(answer, addr); e != nil {
			t.Fatal(e)
		}
	}
}
func TestSingRealmTransfer(t *testing.T) {
	type obj = map[string]any
	cert := singTestTLS(t)
	tok := uuid.NewString()
	udp, e := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if e != nil {
		t.Fatal(e)
	}
	defer udp.Close()
	queried := make(chan bool, 1)
	go func() {
		// Local RFC 5389 Binding responder. The observed IPv4 source is the mapping in this namespace.
		for {
			var buf [1024]byte
			n, addr, e := udp.ReadFromUDP(buf[:])
			if e != nil {
				return
			}
			if n < 20 || binary.BigEndian.Uint16(buf[:]) != 1 {
				continue
			}
			reply := append([]byte{1, 1, 0, 12}, buf[4:20]...)
			reply = append(reply, 0, 32, 0, 8, 0, 1)
			reply = binary.BigEndian.AppendUint16(reply, uint16(addr.Port)^0x2112)
			reply = binary.BigEndian.AppendUint32(reply, binary.BigEndian.Uint32(addr.IP.To4())^0x2112a442)
			if _, err := udp.WriteToUDP(reply, addr); err != nil {
				return
			}
			select {
			case queried <- true:
			default:
			}
		}
	}()
	raw, _ := json.Marshal(obj{"services": []any{obj{"type": "hysteria-realm", "listen": "127.0.0.1", "listen_port": 19345, "tls": cert, "users": []any{obj{"name": "lab", "token": tok}}}}})
	runSingPeer(t, string(raw))
	clientTLS := obj{"enabled": true, "certificate": cert["certificate"], "server_name": "example.org"}
	httpClients := []any{obj{"tag": "control", "version": 2, "tls": clientTLS}}
	realm := obj{"server_url": "https://127.0.0.1:19345", "token": tok, "realm_id": "fixture", "stun_servers": []string{udp.LocalAddr().String()}, "ip_version": 4, "http_client": "control"}
	in, u := singFixture(t, "hysteria2", obj{"tls": cert, "realm": realm}, obj{"http_clients": httpClients, "route": singAllowPrivate["route"]})
	in.Settings = strings.Replace(in.Settings, `"apiPort":19763`, `"apiPort":19762`, 1)
	in.Port = 19889
	b, e := SingConfig(in, u, uuid.NewString())
	if e != nil {
		t.Fatal(e)
	}
	runSingPeer(t, b)
	select {
	case <-queried:
	case <-time.After(5 * time.Second):
		t.Fatal("no STUN binding")
	}
	site := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "realm test") }))
	defer site.Close()
	servicePeer(t, "127.0.0.1", site.Listener.Addr().(*net.TCPAddr).Port, obj{"http_clients": httpClients, "outbounds": []any{obj{"type": "hysteria2", "tag": "hy", "realm": realm, "password": u[0].Password, "tls": clientTLS}}})
	if peerPayload(t, 15*time.Second) != "realm test" {
		t.Fatal("unexpected peer payload")
	}
}

// Subscribers must not reach this server's private side by address, name or a later UDP packet.
func TestSingPrivateReach(t *testing.T) {
	if os.Getenv("SING_BOX_BINARY") == "" {
		t.Skip("requires official Linux binary")
	}
	public := ""
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range addrs {
		if ip, _, _ := net.ParseCIDR(a.String()); ip.To4() != nil && !ip.IsLoopback() && !ip.IsPrivate() {
			public = ip.String()
		}
	}
	if public == "" {
		t.Skip("requires a public address on this host, such as an alias on lo")
	}
	type obj = map[string]any
	const port = 19790
	for _, ip := range []string{"127.0.0.1", "::1", public} {
		l, e := net.Listen("tcp", net.JoinHostPort(ip, "19790"))
		if e != nil {
			t.Fatal(e)
		}
		defer l.Close()
		go func() {
			for {
				c, e := l.Accept()
				if e != nil {
					return
				}
				io.WriteString(c, ip)
				c.Close()
			}
		}()
	}
	private := make(chan string, 64)
	for _, ip := range []string{"127.0.0.1", public} {
		u, e := net.ListenPacket("udp4", net.JoinHostPort(ip, "19790"))
		if e != nil {
			t.Fatal(e)
		}
		defer u.Close()
		go func() {
			var b [512]byte
			for {
				n, a, e := u.ReadFrom(b[:])
				if e != nil {
					return
				}
				if ip != public {
					private <- string(b[:n])
				}
				u.WriteTo(b[:n], a)
			}
		}()
	}
	dns, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer dns.Close()
	names := map[string]string{"public.test.": public, "loop.test.": "127.0.0.1", "meta.test.": "169.254.169.254"}
	asked := make(chan string, 256)
	go func() {
		var b [2048]byte
		for {
			n, a, e := dns.ReadFrom(b[:])
			if e != nil {
				return
			}
			var msg dnsmessage.Message
			if msg.Unpack(b[:n]) != nil || len(msg.Questions) != 1 {
				continue
			}
			q := msg.Questions[0]
			asked <- q.Name.String()
			msg.Response = true
			if ip := names[q.Name.String()]; ip == "" {
				msg.RCode = dnsmessage.RCodeNameError
			} else if q.Type == dnsmessage.TypeA {
				msg.Answers = []dnsmessage.Resource{{Header: dnsmessage.ResourceHeader{Name: q.Name, Class: q.Class, Type: q.Type, TTL: 1}, Body: &dnsmessage.AResource{A: [4]byte(net.ParseIP(ip).To4())}}}
			}
			out, _ := msg.Pack()
			dns.WriteTo(out, a)
		}
	}()
	// Stands in for the VPN relay or a chained proxy and reports the requested host.
	hop, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer hop.Close()
	go func() {
		for {
			c, e := hop.Accept()
			if e != nil {
				return
			}
			go func() {
				defer c.Close()
				var b [262]byte
				if _, e := io.ReadFull(c, b[:3]); e != nil {
					return
				}
				c.Write([]byte{5, 0})
				if _, e := io.ReadFull(c, b[:5]); e != nil {
					return
				}
				host := "address"
				if b[3] == 3 {
					name := make([]byte, int(b[4])+2)
					io.ReadFull(c, name)
					host = string(name[:len(name)-2])
				} else {
					io.ReadFull(c, make([]byte, 5))
				}
				c.Write([]byte{5, 0, 0, 1, 0, 0, 0, 0, 0, 0})
				io.WriteString(c, "hop:"+host)
			}()
		}
	}()
	hopPort := hop.Addr().(*net.TCPAddr).Port
	socks := func(t *testing.T, at int, auth []string, cmd byte, host string) (net.Conn, int) {
		t.Helper()
		var c net.Conn
		for limit := time.Now().Add(15 * time.Second); ; time.Sleep(50 * time.Millisecond) {
			var e error
			if c, e = net.Dial("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(at))); e == nil {
				break
			}
			if time.Now().After(limit) {
				t.Fatal(e)
			}
		}
		t.Cleanup(func() { c.Close() })
		c.SetDeadline(time.Now().Add(5 * time.Second))
		b := make([]byte, 10)
		if auth == nil {
			c.Write([]byte{5, 1, 0})
			io.ReadFull(c, b[:2])
		} else {
			c.Write([]byte{5, 1, 2})
			io.ReadFull(c, b[:2])
			c.Write(slices.Concat([]byte{1, byte(len(auth[0]))}, []byte(auth[0]), []byte{byte(len(auth[1]))}, []byte(auth[1])))
			io.ReadFull(c, b[:2])
		}
		c.Write(slices.Concat([]byte{5, cmd, 0}, socksHost(host, port)))
		if _, e := io.ReadFull(c, b); e != nil || b[1] != 0 {
			c.Close()
			return nil, 0
		}
		return c, int(binary.BigEndian.Uint16(b[8:]))
	}
	for _, tc := range []struct {
		name, typ, vpn string
		fields         obj
	}{
		{"mixed", "mixed", "", nil},
		{"shadowsocks", "shadowsocks", "", nil},
		{"rule", "mixed", "", obj{"outbounds": []any{obj{"type": "socks", "tag": "hop", "server": "127.0.0.1", "server_port": hopPort}, obj{"type": "direct", "tag": "direct"}}, "route": obj{"default_domain_resolver": "lab", "rules": []any{obj{"port": port, "network": []string{"tcp", "udp"}, "domain": []string{"public.test", "loop.test", "meta.test", "localhost"}, "outbound": "direct"}, obj{"ip_cidr": []string{"0.0.0.0/0", "::/0"}, "outbound": "direct"}}}}},
		{"chain", "mixed", "", obj{"outbounds": []any{obj{"type": "socks", "tag": "hop", "server": "127.0.0.1", "server_port": hopPort}}}},
		{"vpn", "mixed", `{"provider":"gone"}`, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fields := obj{"dns": obj{"servers": []any{obj{"type": "udp", "tag": "lab", "server": "127.0.0.1", "server_port": dns.LocalAddr().(*net.UDPAddr).Port}}}}
			maps.Copy(fields, tc.fields)
			listener := obj{}
			if tc.typ == "shadowsocks" {
				listener["method"] = "aes-256-gcm"
			}
			in, users := singFixture(t, tc.typ, listener, fields)
			in.VPNProfile = tc.vpn
			body, e := SingConfig(in, users, uuid.NewString())
			if e != nil {
				t.Fatal(e)
			}
			if tc.vpn != "" {
				// The route of a running VPN, without starting one.
				var cfg, plain obj
				json.Unmarshal([]byte(in.Settings), &plain)
				cfg = plain["config"].(obj)
				if e = injectSingVPN(cfg, in.Tag, hopPort, false); e != nil {
					t.Fatal(e)
				}
				if e = guardSingPrivate(cfg, in.Tag, true); e != nil {
					t.Fatal(e)
				}
				var whole obj
				json.Unmarshal([]byte(body), &whole)
				whole["route"], whole["outbounds"] = cfg["route"], cfg["outbounds"]
				raw, _ := json.Marshal(whole)
				body = string(raw)
			}
			runSingPeer(t, body)
			at, auth := 19880, []string{users[0].Email, users[0].Password}
			if tc.typ == "shadowsocks" {
				at, auth = 19791, nil
				raw, _ := json.Marshal(obj{"log": obj{"disabled": true}, "inbounds": []any{obj{"type": "socks", "listen": "127.0.0.1", "listen_port": at}}, "outbounds": []any{obj{"type": "shadowsocks", "server": "127.0.0.1", "server_port": 19880, "method": "aes-256-gcm", "password": users[0].Password}}})
				runSingPeer(t, string(raw))
			}
			get := func(host string) string {
				c, _ := socks(t, at, auth, 1, host)
				if c == nil {
					return ""
				}
				defer c.Close()
				b, _ := io.ReadAll(c)
				return string(b)
			}
			for len(asked) > 0 {
				<-asked
			}
			for _, host := range []string{"127.0.0.1", "::1", "::ffff:127.0.0.1", "0.0.0.0", "::", "::ffff:0.0.0.0", "169.254.169.254", "10.0.0.1", "100.100.100.200"} {
				if got := get(host); got != "" {
					t.Errorf("reached %s: %q", host, got)
				}
			}
			if tc.name == "chain" || tc.name == "vpn" {
				for _, host := range []string{"public.test", "only-remote.test"} {
					if got := get(host); got != "hop:"+host {
						t.Errorf("%s: %q", host, got)
					}
				}
				if len(asked) != 0 {
					t.Error("leaked a DNS lookup:", <-asked)
				}
				return
			}
			for _, host := range []string{"loop.test", "meta.test", "localhost"} {
				if got := get(host); got != "" {
					t.Errorf("reached %s: %q", host, got)
				}
			}
			for _, host := range []string{public, "public.test"} {
				if got := get(host); got != public {
					t.Errorf("public traffic to %s: %q", host, got)
				}
			}
			for _, hosts := range [][]string{{"127.0.0.1"}, {"loop.test"}, {public, "127.0.0.1", "loop.test"}, {"public.test", "127.0.0.1", "loop.test"}} {
				c, relay := socks(t, at, auth, 3, "0.0.0.0")
				if c == nil {
					t.Fatal("UDP association")
				}
				u, e := net.Dial("udp4", net.JoinHostPort("127.0.0.1", strconv.Itoa(relay)))
				if e != nil {
					t.Fatal(e)
				}
				for i, host := range hosts {
					u.Write(slices.Concat([]byte{0, 0, 0}, socksHost(host, port), []byte("to "+host)))
					var b [512]byte
					u.SetReadDeadline(time.Now().Add(time.Second))
					n, e := u.Read(b[:])
					if i == 0 && strings.HasPrefix(host, "127.") != (e != nil) && host != "loop.test" || i == 0 && host != "loop.test" && e == nil && !strings.HasSuffix(string(b[:n]), "to "+host) {
						t.Errorf("UDP %s: %q %v", host, b[:n], e)
					}
				}
				u.Close()
				c.Close()
			}
			for len(private) > 0 {
				t.Errorf("UDP reached loopback: %q", <-private)
			}
		})
	}
}

func socksHost(host string, port int) []byte {
	out := append([]byte{3, byte(len(host))}, host...)
	if ip := net.ParseIP(host); ip != nil && !strings.Contains(host, ":") {
		out = append([]byte{1}, ip.To4()...)
	} else if ip != nil {
		out = append([]byte{4}, ip.To16()...)
	}
	return binary.BigEndian.AppendUint16(out, uint16(port))
}

// The control listener starts before asynchronous VPN authentication finishes.
func peerPayload(t *testing.T, wait time.Duration) string {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), wait)
	defer cancel()
	client := http.Client{Timeout: 8 * time.Second, Transport: &http.Transport{DisableKeepAlives: true}}
	req, err := http.NewRequestWithContext(ctx, "GET", "http://127.0.0.1:19880/", nil)
	if err != nil {
		t.Fatal(err)
	}
	for {
		resp, e := client.Do(req)
		if e == nil {
			defer resp.Body.Close()
			data, e := io.ReadAll(resp.Body)
			if e != nil || resp.StatusCode != 200 {
				t.Fatal("invalid HTTP transfer", e)
			}
			return string(data)
		}
		if ctx.Err() != nil {
			t.Fatal(e)
		}
		time.Sleep(250 * time.Millisecond)
	}
}
