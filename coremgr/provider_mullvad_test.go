package coremgr

import (
	"bytes"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/mhsanaei/3x-ui/v2/internal/util/wireguard"
	"github.com/quic-go/quic-go/http3"
)

func TestMullvadValidation(t *testing.T) {
	peer := map[string]any{"address": "192.0.2.1", "port": 51820}
	for method, extra := range map[string]string{"quic": `{"endpoint":"127.0.0.1:99","hostname":"relay.test","token":"Bearer secret"}`, "lwo": "", "udp2tcp": `{"endpoint":"bad:8080","token":"secret"}`, "shadowsocks": `{"endpoint":"0.0.0.0:0"}`, "other": `{}`} {
		if _, e := mullvadTransport(method, peer, map[string]string{"extra": extra}, false); e == nil || strings.Contains(e.Error(), "secret") {
			t.Error(method)
		}
	}
	if cleanup, e := mullvadTransport("udp2tcp", peer, map[string]string{"extra": `{"endpoint":"server.test:443"}`}, false); e != nil || cleanup != nil || peer["address"] != "192.0.2.1" {
		t.Fatal("validation modified peer", e)
	}
	key := bytes.Repeat([]byte{0xab}, 32)
	for kind, n := range map[byte]int{1: 148, 2: 92, 3: 64, 4: 32} {
		p := make([]byte, n+12)
		p[0] = kind
		if !lwoV1(p, key, false) || p[0] != kind^0xab || p[1]&128 == 0 || p[n-1] != 0xab || p[n] != 0 {
			t.Fatal("bad LWO header", kind)
		}
		if !lwoV1(p, key, true) || p[0] != kind || p[1] != 0 || p[n-1] != 0 {
			t.Fatal("bad LWO decode", kind)
		}
	}
}

func mullvadUDP(t *testing.T) *net.UDPConn {
	t.Helper()
	l, e := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { l.Close() })
	return l
}

func mullvadBox(t *testing.T, conf map[string]any) {
	t.Helper()
	raw, e := json.Marshal(conf)
	if e != nil {
		t.Fatal(e)
	}
	cmd := exec.Command(os.Getenv("MULLVAD_SING_BOX"), "run", "-c", "stdin")
	cmd.Stdin = bytes.NewReader(raw)
	cmd.Dir = t.TempDir()
	if e := cmd.Start(); e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { cmd.Process.Kill(); cmd.Wait() })
	for end := time.Now().Add(5 * time.Second); time.Now().Before(end); {
		ep := conf["endpoints"].([]any)[0].(map[string]any)
		if port, server := ep["listen_port"].(int); server {
			probe, e := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: port})
			if e != nil {
				return
			}
			probe.Close()
		} else {
			port := int(conf["inbounds"].([]any)[0].(map[string]any)["listen_port"].(float64))
			c, e := net.DialTimeout("tcp", "127.0.0.1:"+strconv.Itoa(port), time.Second)
			if e == nil {
				c.Close()
				return
			}
		}
		time.Sleep(40 * time.Millisecond)
	}
	t.Fatal("sing-box not ready")
}

// Linux Docker --network none. Both WireGuard ends run in sing-box userspace.
// No host tunnels, routes or commercial access are needed.
func TestMullvadWireGuard(t *testing.T) {
	if os.Getenv("MULLVAD_SING_BOX") == "" {
		t.Skip("set MULLVAD_SING_BOX to pinned sing-box")
	}
	for _, name := range []string{"lwo", "lwo-v2", "udp2tcp", "shadowsocks", "quic", "wg-tcp"} {
		t.Run(name, func(t *testing.T) {
			method := strings.TrimSuffix(name, "-v2")
			v2 := name == "lwo-v2"
			serverKey, serverPublic, e := wireguard.GenerateWireguardKeypair()
			if e != nil {
				t.Fatal(e)
			}
			clientKey, clientPublic, e := wireguard.GenerateWireguardKeypair()
			if e != nil {
				t.Fatal(e)
			}
			free := mullvadUDP(t)
			server := free.LocalAddr().(*net.UDPAddr)
			free.Close()
			endpoint := map[string]any{"type": "wireguard", "tag": "server", "address": []string{"10.201.0.1/32"}, "mtu": 1280, "private_key": serverKey, "listen_port": server.Port,
				"peers": []any{map[string]any{"public_key": clientPublic, "allowed_ips": []string{"10.201.0.2/32"}}}}
			serverCfg := map[string]any{"log": map[string]string{"level": "error"}, "endpoints": []any{endpoint}, "outbounds": []any{map[string]string{"type": "direct", "tag": "out"}}, "route": map[string]any{"final": "out", "rules": []any{map[string]any{"ip_cidr": "192.0.2.22/32", "action": "route", "outbound": "out", "override_address": "127.0.0.1"}}}}
			extra := map[string]string{}
			compressed := make(chan bool, 1)
			switch method {
			case "lwo":
				inbound := mullvadUDP(t)
				extra["endpoint"] = inbound.LocalAddr().String()
				clientMask, _ := base64.StdEncoding.DecodeString(clientPublic)
				serverMask, _ := base64.StdEncoding.DecodeString(serverPublic)
				go func() {
					p := make([]byte, 2048)
					var src *net.UDPAddr
					for {
						n, a, e := inbound.ReadFromUDP(p)
						if e != nil {
							return
						}
						if v2 {
							if a.Port == server.Port {
								if src != nil && wgPacket(p[:n]) {
									inbound.WriteToUDP(lwoV2Encode(p[:n], serverMask), src)
								}
							} else if n > 1 && p[1]&0xc0 == 0x40 {
								if size := lwoV2Decode(p[:n], serverMask); size > 0 {
									src = a
									inbound.WriteToUDP(p[:size], server)
								}
							}
						} else if a.Port == server.Port {
							if src != nil && lwoV1(p[:n], clientMask, false) {
								inbound.WriteToUDP(p[:n], src)
							}
						} else if lwoV1(p[:n], serverMask, true) {
							src = a
							inbound.WriteToUDP(p[:n], server)
						}
					}
				}()
			case "udp2tcp", "wg-tcp":
				inbound, e := net.Listen("tcp", "127.0.0.1:0")
				if e != nil {
					t.Fatal(e)
				}
				t.Cleanup(func() { inbound.Close() })
				extra["endpoint"] = inbound.Addr().String()
				relay := mullvadUDP(t)
				go func() {
					conn, e := inbound.Accept()
					if e != nil {
						return
					}
					defer conn.Close()
					go func() {
						p := make([]byte, 2048)
						var prefix [8]byte
						var next uint64
						for {
							n, _, e := relay.ReadFromUDP(p[2:])
							if e != nil {
								return
							}
							encoded := uint16(n)
							if method == "wg-tcp" && n >= 32 && p[2] == 4 {
								count := binary.LittleEndian.Uint64(p[10:])
								if bytes.Equal(prefix[:], p[2:10]) && count == next {
									n = copy(p[2:], p[18:n+2])
									encoded = uint16(n) | 0x8000
									select {
									case compressed <- true:
									default:
									}
								} else {
									copy(prefix[:], p[2:10])
								}
								next = count + 1
							}
							binary.BigEndian.PutUint16(p, encoded)
							if _, e = conn.Write(p[:n+2]); e != nil {
								return
							}
						}
					}()
					for {
						var n uint16
						if binary.Read(conn, binary.BigEndian, &n) != nil {
							return
						}
						p := make([]byte, n)
						if _, e := io.ReadFull(conn, p); e != nil {
							return
						}
						relay.WriteToUDP(p, server)
					}
				}()
			case "shadowsocks":
				free := mullvadUDP(t)
				extra["endpoint"] = free.LocalAddr().String()
				port := free.LocalAddr().(*net.UDPAddr).Port
				free.Close()
				serverCfg["inbounds"] = []any{map[string]any{"type": "shadowsocks", "network": "udp", "listen": "127.0.0.1", "listen_port": port, "method": "aes-256-gcm", "password": "mullvad"}}
			case "quic":
				mullvadTestQUIC(t, extra, server)
			}
			mullvadBox(t, serverCfg)
			raw := fmt.Sprintf("[Interface]\nPrivateKey=%s\nAddress=10.201.0.2/32\nMTU=1280\n[Peer]\nPublicKey=%s\nAllowedIPs=0.0.0.0/0\nEndpoint=%s", clientKey, serverPublic, server)
			jsonExtra, _ := json.Marshal(extra)
			if v2 {
				jsonExtra, _ = json.Marshal(map[string]any{"endpoint": extra["endpoint"], "version": 2})
			}
			socks := gostTestPort(t)
			i := Instance{Kind: VPN, Name: "test", Port: socks, Options: map[string]string{"provider": "mullvad", "method": method, "profile": raw, "extra": string(jsonExtra)}}
			if method == "wg-tcp" {
				i.Options["provider"] = "proton"
			}
			config, cleanup, e := providerConfig(i, true)
			if e != nil {
				t.Fatal(e)
			}
			t.Cleanup(cleanup)
			var cfg map[string]any
			if json.Unmarshal([]byte(config), &cfg) != nil {
				t.Fatal("invalid provider config")
			}
			ep := cfg["endpoints"].([]any)[0].(map[string]any)
			peer := ep["peers"].([]any)[0].(map[string]any)
			if peer["address"] != "127.0.0.1" || strings.Contains(config, extra["token"]) && extra["token"] != "" {
				t.Fatal("unsafe provider config")
			}
			mullvadBox(t, cfg)
			dst := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.Copy(w, r.Body) }))
			defer dst.Close()
			tr := &http.Transport{DisableKeepAlives: true, Proxy: http.ProxyURL(&url.URL{Scheme: "socks5", Host: "127.0.0.1:" + strconv.Itoa(socks)})}
			client := http.Client{Timeout: 6 * time.Second, Transport: tr}
			data := make([]byte, 32768)
			rand.Read(data)
			res, e := client.Post(strings.Replace(dst.URL, "127.0.0.1", "192.0.2.22", 1), "application/octet-stream", bytes.NewReader(data))
			if e != nil {
				t.Fatal(e)
			}
			defer res.Body.Close()
			got, e := io.ReadAll(res.Body)
			if e != nil || !bytes.Equal(got, data) {
				t.Fatal("traffic mismatch", e)
			}
			if method == "wg-tcp" && len(compressed) == 0 {
				t.Fatal("compressed frames not exercised")
			}
			cleanup()
			check, e := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: int(peer["port"].(float64))})
			if e != nil {
				t.Fatal("loopback leaked", e)
			}
			check.Close()
		})
	}
}
func mullvadTestQUIC(t *testing.T, extra map[string]string, target *net.UDPAddr) {
	sock := mullvadUDP(t)
	extra["endpoint"] = sock.LocalAddr().String()
	extra["hostname"] = "example.com"
	extra["token"] = rand.Text()
	srv := httptest.NewTLSServer(http.NotFoundHandler())
	defer srv.Close()
	extra["caPEM"] = string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}))
	h := &http3.Server{EnableDatagrams: true, TLSConfig: &tls.Config{Certificates: srv.TLS.Certificates}}
	h.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Proto != "connect-udp" || r.URL.Path != "/.well-known/masque/udp/127.0.0.1/"+strconv.Itoa(target.Port)+"/" || r.Header.Get("Authorization") != "Bearer "+extra["token"] || r.Header.Get("Capsule-Protocol") != "?1" {
			http.Error(w, "denied", http.StatusForbidden)
			return
		}
		conn, e := net.DialUDP("udp", nil, target)
		if e != nil {
			return
		}
		defer conn.Close()
		w.WriteHeader(200)
		stream := w.(http3.HTTPStreamer).HTTPStream()
		go func() {
			p := make([]byte, 2048)
			var id byte
			for {
				n, e := conn.Read(p)
				if e != nil {
					return
				}
				if n <= 1100 {
					stream.SendDatagram(append([]byte{0}, p[:n]...))
					continue
				}
				id++
				stream.SendDatagram(append([]byte{1, 0, id, 2, 2}, p[900:n]...))
				stream.SendDatagram(append([]byte{1, 0, id, 1, 2}, p[:900]...))
			}
		}()
		pieces := map[uint16][2][]byte{}
		for {
			p, e := stream.ReceiveDatagram(r.Context())
			if e != nil || len(p) < 2 {
				return
			}
			if p[0] == 0 {
				conn.Write(p[1:])
				continue
			}
			if len(p) < 6 || p[0] != 1 || p[3] < 1 || p[3] > 2 || p[4] != 2 {
				return
			}
			id := binary.BigEndian.Uint16(p[1:])
			pair := pieces[id]
			pair[p[3]-1] = p[5:]
			pieces[id] = pair
			if pair[0] != nil && pair[1] != nil {
				conn.Write(append(pair[0], pair[1]...))
				delete(pieces, id)
			}
		}
	})
	go h.Serve(sock)
	t.Cleanup(func() { h.Close() })
}

func TestMullvadQUICTrust(t *testing.T) {
	extra := map[string]string{}
	target := mullvadUDP(t).LocalAddr().(*net.UDPAddr)
	mullvadTestQUIC(t, extra, target)
	config := mullvadSettings{Endpoint: extra["endpoint"], Hostname: extra["hostname"], Token: extra["token"], target: target.AddrPort()}
	if link, e := config.openQUIC(t.Context()); e == nil {
		link.close()
		t.Fatal("untrusted QUIC certificate accepted")
	}
	config.roots = x509.NewCertPool()
	if !config.roots.AppendCertsFromPEM([]byte(extra["caPEM"])) {
		t.Fatal("test CA")
	}
	config.Token = rand.Text()
	if link, e := config.openQUIC(t.Context()); e == nil {
		link.close()
		t.Fatal("wrong authorization accepted")
	}
}

func TestMullvadTCPReconnect(t *testing.T) {
	server, e := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if e != nil {
		t.Fatal(e)
	}
	defer server.Close()
	opts := map[string]string{"extra": fmt.Sprintf(`{"endpoint":%q}`, server.Addr().String())}
	peer := map[string]any{"address": "192.0.2.1", "port": 51820}
	cleanup, e := mullvadTransport("udp2tcp", peer, opts, true)
	if e != nil {
		t.Fatal(e)
	}
	defer cleanup()
	local := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: peer["port"].(int)}
	client, second := mullvadUDP(t), mullvadUDP(t)
	packet := make([]byte, 148)
	packet[0] = 1
	rand.Read(packet[4:])
	for round := range 2 {
		if round == 1 {
			time.Sleep(1100 * time.Millisecond)
			second.WriteToUDP(packet, local)
		}
		client.WriteToUDP(packet, local)
		server.SetDeadline(time.Now().Add(2 * time.Second))
		c, e := server.Accept()
		if e != nil {
			t.Fatal(e)
		}
		c.SetDeadline(time.Now().Add(time.Second))
		frame := make([]byte, len(packet)+2)
		if _, e := io.ReadFull(c, frame); e != nil || binary.BigEndian.Uint16(frame) != 148 || !bytes.Equal(frame[2:], packet) {
			t.Fatal("bad frame", e)
		}
		c.Write(frame[:1])
		c.Write(frame[1:])
		c.Close()
		client.SetReadDeadline(time.Now().Add(time.Second))
		got := make([]byte, len(packet))
		if _, e := client.Read(got); e != nil || !bytes.Equal(got, packet) {
			t.Fatal("lost frame", e)
		}
	}
	second.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
	if n, _ := second.Read(packet); n != 0 {
		t.Fatal("unrelated loopback sender accepted")
	}
}

func TestMullvadLWOV2(t *testing.T) {
	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(i)
	}
	for _, kind := range []byte{1, 2, 3, 4} {
		n := wgSize(kind)
		p := make([]byte, n)
		p[0] = kind
		rand.Read(p[4:])
		encoded := lwoV2Encode(bytes.Clone(p), key)
		switch kind {
		case 1, 2:
			if len(encoded) <= n || len(encoded) > n+256 {
				t.Fatal("handshake padding")
			}
		case 3:
			if !bytes.Equal(encoded, p) {
				t.Fatal("cookie changed")
			}
		case 4:
			if !bytes.Equal(encoded[:4], []byte{36, 96, 36, 38}) || !bytes.Equal(encoded[16:], p[16:]) {
				t.Fatal("data mask")
			}
		}
		if kind != 3 {
			for _, idx := range []int{1, 2, 3} {
				bad := bytes.Clone(encoded)
				bad[idx] ^= 1
				if lwoV2Decode(bad, key) != 0 {
					t.Fatal("accepted invalid marker", idx)
				}
			}
		}
		if lwoV2Decode(encoded, key) != n || !bytes.Equal(encoded[:n], p) {
			t.Fatal("round trip", kind)
		}
	}
	for _, n := range []int{31, 91, 92, 348, 349} {
		b := make([]byte, n)
		b[0] = 2
		lwoV2Mask(b, key, min(len(b), 92))
		b[1] = byte(n)&63 | 64
		if (lwoV2Decode(b, key) == 92) != (n == 92 || n == 348) {
			t.Fatal("handshake bounds", n)
		}
	}
	for _, v := range []string{"0", "3", "-1", `"2"`} {
		if _, err := mullvadTransport("udp2tcp", map[string]any{"address": "192.0.2.1", "port": 51820}, map[string]string{"extra": `{"endpoint":"test.example:443","version":` + v + "}"}, false); err == nil {
			t.Fatal("non-LWO version accepted")
		}
	}
}
