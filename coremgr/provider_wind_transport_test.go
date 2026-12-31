package coremgr

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os/exec"
	"strings"
	"testing"
	"time"

	"golang.org/x/net/websocket"
)

func windFixture(t *testing.T, method string, port int) (Instance, map[string]any) {
	t.Helper()
	raw, server := providerTestOVPN(t, "tcp", port)
	password := vpnTestSecret()
	raw, _, _ = strings.Cut(raw, "<cert>")
	raw += "auth-user-pass\n"
	server["users"] = []map[string]string{{"username": "fixture", "password": password}}
	trust := server["tls"].(map[string]any)
	trust["verify_client_certificate"] = "none"
	delete(trust, "client_certificate")
	extra := fmt.Sprintf(`{"username":"fixture","password":%q,"endpoint":"192.0.2.3:443","serverName":"outer.example.org"}`, password)
	return Instance{Kind: VPN, Port: gostTestPort(t), Options: map[string]string{"provider": "windscribe", "method": method, "profile": raw, "extra": extra}}, server
}

func TestWindManualTransport(t *testing.T) {
	i, _ := windFixture(t, "stealth", 1194)
	for _, method := range []string{"stealth", "wstunnel"} {
		i.Options["method"] = method
		data, cleanup, err := providerConfig(i, false)
		if err != nil || cleanup != nil || strings.Contains(data, "192.0.2.3") || strings.Contains(data, "outer.example.org") {
			t.Fatal("manual transport preflight", err)
		}
		extra := i.Options["extra"]
		for _, invalid := range []string{strings.Replace(extra, "192.0.2.3", "127.0.0.1", 1), strings.Replace(extra, "outer.example.org", "", 1), strings.Replace(extra, ":443", ":70000", 1), strings.Replace(extra, "}", `,"insecure":true}`, 1)} {
			i.Options["extra"] = invalid
			if _, _, err := providerConfig(i, false); err == nil {
				t.Fatal("unsafe endpoint")
			}
		}
		i.Options["extra"] = extra
	}
	raw := i.Options["profile"]
	for _, invalid := range []string{strings.Replace(raw, "tcp4-client", "udp4", 1), raw + "\nremote vpn.example.org 443\n", strings.Replace(raw, "verify-x509-name", "#verify-x509-name", 1)} {
		i.Options["profile"] = invalid
		if _, _, err := providerConfig(i, false); err == nil {
			t.Fatal("unsafe inner tunnel")
		}
	}
}

func TestWindManualTransportTransfer(t *testing.T) {
	type obj = map[string]any
	ca, err := loadVPNCA(t.TempDir()+"/issuer", true)
	if err != nil {
		t.Fatal(err)
	}
	cert, key, err := ca.issue("outer.example.org", true)
	if err != nil {
		t.Fatal(err)
	}
	identity, err := tls.X509KeyPair(cert, key)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(ca.cert)
	for _, method := range []string{"stealth", "wstunnel"} {
		t.Run(method, func(t *testing.T) {
			port := gostTestPort(t)
			i, server := windFixture(t, method, port)
			providerTestCore(t, "run", obj{"endpoints": []any{server}, "outbounds": []any{obj{"type": "direct", "tag": "direct"}}, "route": obj{"final": "direct"}})
			cfg := &tls.Config{ServerName: "outer.example.org", RootCAs: roots, MinVersion: tls.VersionTLS12}
			listener, e := tls.Listen("tcp4", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{identity}, MinVersion: tls.VersionTLS12})
			if e != nil {
				t.Fatal(e)
			}
			t.Cleanup(func() { listener.Close() })
			ctx := t.Context()
			forward := func(c net.Conn) {
				defer c.Close()
				back, e := net.DialTimeout("tcp4", fmt.Sprintf("127.0.0.1:%d", port), time.Second)
				if e != nil {
					return
				}
				windCopy(ctx, c, back)
			}
			if method == "stealth" {
				go func() {
					for {
						c, e := listener.Accept()
						if e != nil {
							return
						}
						go forward(c)
					}
				}()
			} else {
				mux := http.NewServeMux()
				mux.Handle("/tcp/127.0.0.1/1194", websocket.Handler(func(c *websocket.Conn) { c.PayloadType = websocket.BinaryFrame; forward(c) }))
				httpServer := &http.Server{Handler: mux, ReadHeaderTimeout: 2 * time.Second}
				go httpServer.Serve(listener)
				t.Cleanup(func() { httpServer.Close() })
			}
			target := listener.Addr().String()
			for _, bad := range []*tls.Config{{ServerName: "wrong.example.org", RootCAs: roots}, {ServerName: "outer.example.org", RootCAs: x509.NewCertPool()}} {
				if c, e := dialWindTransport(ctx, method, target, bad); e == nil {
					c.Close()
					t.Fatal("outer identity not checked")
				}
			}
			data, _, e := providerConfig(i, false)
			var config obj
			if e != nil || json.Unmarshal([]byte(data), &config) != nil {
				t.Fatal("bad profile", e)
			}
			ep := config["endpoints"].([]any)[0].(obj)
			// Only the test peer and CA differ; production accepts neither local
			// endpoint addresses nor certificates from the input profile as outer CAs.
			cleanup, e := startWindTransport(ep, method, target, cfg)
			if e != nil {
				t.Fatal(e)
			}
			t.Cleanup(cleanup)
			providerTestCore(t, "check", config)
			providerTestCore(t, "run", config)
			site := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.Copy(w, r.Body) }))
			defer site.Close()
			proxy, _ := url.Parse(fmt.Sprintf("socks5://127.0.0.1:%d", i.Port))
			client := http.Client{Timeout: 2 * time.Second, Transport: &http.Transport{Proxy: http.ProxyURL(proxy), DisableKeepAlives: true}}
			expected := strings.Repeat("wind-test", 4096)
			for until := time.Now().Add(10 * time.Second); time.Now().Before(until); time.Sleep(100 * time.Millisecond) {
				res, e := client.Post(fmt.Sprintf("http://10.8.0.1:%d", site.Listener.Addr().(*net.TCPAddr).Port), "application/octet-stream", strings.NewReader(expected))
				if e != nil {
					continue
				}
				data, _ := io.ReadAll(res.Body)
				res.Body.Close()
				if string(data) == expected {
					testWindUDP(t, i)
					return
				}
			}
			t.Fatal("no round trip through verified outer TLS")
		})
	}
}

// Exercise the actual SOCKS association and OpenVPN payload, independent of
// the TCP-only outer transport. No other path reaches the private peer.
func testWindUDP(t *testing.T, i Instance) {
	t.Helper()
	i.Name = "wind"
	m := Manager{instances: map[string]Instance{i.Name: i}, jobs: map[string]*child{i.Name: {cmd: &exec.Cmd{}, ready: true, done: make(chan struct{})}}}
	defer func() { m.mu.Lock(); m.jobs = nil; m.mu.Unlock(); m.Close() }()
	raw, _ := json.Marshal(vpnChoice{Provider: "windscribe", Method: i.Options["method"], Account: i.Name})
	proxy, tcpOnly, e := m.VPNRoute(string(raw))
	if e != nil || tcpOnly {
		t.Fatal("UDP unavailable", e)
	}
	c, e := net.DialTimeout("tcp4", fmt.Sprintf("127.0.0.1:%d", proxy), time.Second)
	if e != nil {
		t.Fatal(e)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(3 * time.Second))
	c.Write([]byte{5, 1, 0, 5, 3, 0, 1, 0, 0, 0, 0, 0, 0})
	var header [12]byte
	if _, e = io.ReadFull(c, header[:]); e != nil || header[3] != 0 || header[5] != 1 {
		t.Fatal("association failed", e)
	}
	u, e := net.DialUDP("udp4", nil, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: int(header[10])*256 + int(header[11])})
	if e != nil {
		t.Fatal(e)
	}
	defer u.Close()
	sink := mullvadUDP(t)
	port := sink.LocalAddr().(*net.UDPAddr).Port
	data := []byte{0, 0, 0, 1, 10, 8, 0, 1, byte(port >> 8), byte(port), 'w'}
	u.SetDeadline(time.Now().Add(3 * time.Second))
	sink.SetDeadline(time.Now().Add(3 * time.Second))
	if _, e = u.Write(data); e != nil {
		t.Fatal(e)
	}
	var buf [32]byte
	n, src, e := sink.ReadFromUDP(buf[:])
	if e != nil || n != 1 || buf[0] != 'w' {
		t.Fatal("UDP did not reach peer", e)
	}
	sink.WriteToUDP([]byte{'r'}, src)
	n, e = u.Read(buf[:])
	if e != nil || n != 11 || buf[10] != 'r' {
		t.Fatal("UDP reply failed", e)
	}
}
