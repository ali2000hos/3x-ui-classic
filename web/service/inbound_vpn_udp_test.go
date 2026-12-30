package service

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"sync"
	"testing"
	"time"

	"github.com/mhsanaei/3x-ui/v2/coremgr"
	"github.com/mhsanaei/3x-ui/v2/database/model"
	"github.com/mhsanaei/3x-ui/v2/internal/util/wireguard"
	"github.com/mhsanaei/3x-ui/v2/xray"
)

// Each user-space peer maps a TEST-NET destination to a different local
// responder, so a direct path or wrong account cannot pass the test.
func vpnUDPPeer(t *testing.T, m *coremgr.Manager, name, account string) {
	t.Helper()
	local := func() *net.UDPConn {
		s, e := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if e != nil {
			t.Fatal(e)
		}
		return s
	}
	sink := local()
	t.Cleanup(func() { sink.Close() })
	go func() {
		buf := make([]byte, 1500)
		for {
			n, a, e := sink.ReadFromUDP(buf)
			if e != nil {
				return
			}
			if n > 0 {
				if n > 12 && buf[0] == 0 && buf[2] == 1 && buf[5] == 1 {
					buf[2] |= 128
				} else {
					buf[0] = name[0]
				}
				sink.WriteToUDP(buf[:n], a)
			}
		}
	}()
	serverKey, serverPublic, e := wireguard.GenerateWireguardKeypair()
	if e != nil {
		t.Fatal(e)
	}
	clientKey, clientPublic, e := wireguard.GenerateWireguardKeypair()
	if e != nil {
		t.Fatal(e)
	}
	probe := local()
	addr := probe.LocalAddr().(*net.UDPAddr)
	probe.Close()
	endpoint := map[string]any{"type": "wireguard", "tag": "wg", "address": []string{"10.201.0.1/32"}, "listen_port": addr.Port, "private_key": serverKey, "peers": []any{map[string]any{"public_key": clientPublic, "allowed_ips": []string{"10.201.0.2/32"}}}}
	rule := map[string]any{"ip_cidr": "192.0.2.22/32", "action": "route", "outbound": "out", "override_address": "127.0.0.1", "override_port": sink.LocalAddr().(*net.UDPAddr).Port}
	cfg := map[string]any{"endpoints": []any{endpoint}, "outbounds": []any{map[string]string{"type": "direct", "tag": "out"}}, "route": map[string]any{"rules": []any{rule}, "final": "out"}}
	runVPNCore(t, os.Getenv("SING_BOX_BINARY"), "stdin", cfg)
	profile := fmt.Sprintf("[Interface]\nPrivateKey=%s\nAddress=10.201.0.2/32\n[Peer]\nPublicKey=%s\nAllowedIPs=0.0.0.0/0\nEndpoint=%s", clientKey, serverPublic, addr)
	i := coremgr.Instance{Name: name, Kind: coremgr.VPN, Version: "1.14.12", Options: map[string]string{"account": account, "provider": "custom", "method": "wireguard", "profile": profile}}
	if _, e = m.ConfirmedAction("create", i, true); e != nil {
		t.Fatal(e)
	}
	if _, e = m.Action("start", i); e != nil {
		t.Fatal(e)
	}
}

func runVPNCore(t *testing.T, bin, source string, cfg any) {
	t.Helper()
	data, e := json.Marshal(cfg)
	if e != nil {
		t.Fatal(e)
	}
	cmd := exec.CommandContext(t.Context(), bin, "run", "-c", source)
	cmd.Dir = t.TempDir()
	cmd.Stdin = bytes.NewReader(data)
	if e = cmd.Start(); e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { cmd.Process.Kill(); cmd.Wait() })
}

func TestVPNRouteUDPWireGuard(t *testing.T) {
	if os.Getenv("SB_RELEASE") == "" || os.Getenv("SING_BOX_BINARY") == "" {
		t.Skip("requires sing-box and verified archive")
	}
	m, e := coremgr.New(t.TempDir())
	if e != nil {
		t.Fatal(e)
	}
	defer m.Close()
	if e = m.Install(t.Context(), coremgr.VPN, "1.14.12", &http.Client{Transport: singArchive{}}, false); e != nil {
		t.Fatal(e)
	}
	for _, name := range []string{"main", "backup", "foreign"} {
		account := "work"
		if name == "foreign" {
			account = "other"
		}
		vpnUDPPeer(t, m, name, account)
	}
	const selection = `{"provider":"custom","method":"wireguard","account":"work","server":"main","failover":true}`
	proxy, tcpOnly, e := m.VPNRoute(selection)
	if e != nil || tcpOnly {
		t.Fatal("UDP unavailable", e)
	}
	test := func(t *testing.T, port int, want byte) {
		t.Helper()
		u := openVPNUDP(t, port)
		packet := []byte{0, 0, 0, 1, 192, 0, 2, 22, 1, 187, 0, 1, 2, 3}
		if _, e := u.Write(packet); e != nil {
			t.Fatal(e)
		}
		u.SetReadDeadline(time.Now().Add(4 * time.Second))
		b := make([]byte, 32)
		n, e := u.Read(b)
		packet[10] = want
		if e != nil || !bytes.Equal(b[:n], packet) {
			t.Fatal("bad packet", b[:n], e)
		}
	}
	test(t, proxy, 'm')
	for _, engine := range []string{"sing-box", "xray"} {
		t.Run(engine, func(t *testing.T) {
			port, e := findAvailablePort()
			if e != nil {
				t.Fatal(e)
			}
			if engine == "sing-box" {
				cfg := map[string]any{"inbounds": []any{map[string]any{"type": "socks", "tag": "in", "listen": "127.0.0.1", "listen_port": port}}}
				if e = injectSingVPN(cfg, "in", proxy, true); e != nil {
					t.Fatal(e)
				}
				runVPNCore(t, os.Getenv("SING_BOX_BINARY"), "stdin", cfg)
			} else {
				bin := os.Getenv("POLICY_XRAY_BINARY")
				if bin == "" {
					t.Skip("set POLICY_XRAY_BINARY")
				}
				var cfg xray.Config
				raw := fmt.Sprintf(`{"inbounds":[{"protocol":"socks","tag":"in","listen":"127.0.0.1","port":%d,"settings":{"auth":"noauth","udp":true}}],"outbounds":[{"protocol":"blackhole","tag":"block"}]}`, port)
				if e = json.Unmarshal([]byte(raw), &cfg); e != nil {
					t.Fatal(e)
				}
				if e = injectXrayVPN(&cfg, []*model.Inbound{{Id: 1, Tag: "in", Enable: true, VPNProfile: selection}}, func(string) int { return proxy }); e != nil {
					t.Fatal(e)
				}
				runVPNCore(t, bin, "stdin:", &cfg)
			}
			if e = waitForPort(t.Context(), port, 3*time.Second); e != nil {
				t.Fatal(e)
			}
			test(t, port, 'm')
			dns := openVPNUDP(t, port)
			request := []byte{0, 0, 0, 1, 192, 0, 2, 22, 0, 53, 0, 12, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 1, 't', 4, 't', 'e', 's', 't', 0, 0, 1, 0, 1}
			if _, err := dns.Write(request); err != nil {
				t.Fatal(err)
			}
			dns.SetReadDeadline(time.Now().Add(4 * time.Second))
			response := make([]byte, 128)
			n, err := dns.Read(response)
			request[12] |= 128
			if err != nil || !bytes.Equal(response[:n], request) {
				t.Fatal("DNS did not round-trip via peer", err, n)
			}
		})
	}
	change := func(name, action string) {
		if _, e := m.Action(action, coremgr.Instance{Name: name}); e != nil {
			t.Fatal(e)
		}
	}
	const flows, packets, size = 32, 16, 1024
	var group sync.WaitGroup
	start := make(chan struct{})
	before := m.VPNQuality()
	for id := range flows {
		u := openVPNUDP(t, proxy)
		group.Go(func() {
			<-start
			data := make([]byte, size+10)
			copy(data, []byte{0, 0, 0, 1, 192, 0, 2, 22, 1, 187, 'm', byte(id)})
			reply := make([]byte, len(data)+1)
			u.SetDeadline(time.Now().Add(10 * time.Second))
			for seq := range packets {
				data[12] = byte(seq)
				if _, err := u.Write(data); err != nil {
					t.Error(err)
					return
				}
				n, err := u.Read(reply)
				if err != nil || !bytes.Equal(reply[:n], data) {
					t.Error("wrong UDP flow", id, seq, n, err)
					return
				}
			}
		})
	}
	started := time.Now()
	close(start)
	group.Wait()
	t.Logf("%d associations, %d bytes each way in %s", flows, flows*packets*size, time.Since(started))
	after := m.VPNQuality()
	// The last UDP write can be read before its counter increments.
	for end := time.Now().Add(time.Second); after["down"]-before["down"] < flows*packets*size && time.Now().Before(end); {
		time.Sleep(time.Millisecond)
		after = m.VPNQuality()
	}
	if after["up"]-before["up"] != flows*packets*size || after["down"]-before["down"] != flows*packets*size {
		t.Fatal("payload totals", before, after)
	}
	deny := func(port int) {
		t.Helper()
		c, err := net.DialTimeout("tcp4", fmt.Sprintf("127.0.0.1:%d", port), time.Second)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		c.SetDeadline(time.Now().Add(time.Second))
		c.Write([]byte{5, 1, 0, 5, 3, 0, 1, 0, 0, 0, 0, 0, 0})
		var response [12]byte
		if _, err = io.ReadFull(c, response[:]); err == nil && response[3] == 0 {
			t.Fatal("crossed account or fixed-server constraint")
		}
	}
	fixed, _, err := m.VPNRoute(`{"provider":"custom","method":"wireguard","account":"work","server":"main"}`)
	if err != nil {
		t.Fatal(err)
	}
	change("main", "stop")
	deny(fixed)
	test(t, proxy, 'b')
	change("main", "start")
	test(t, proxy, 'm')
	change("main", "stop")
	change("backup", "stop")
	if m.VPNQuality()["ready"] != 1 {
		t.Fatal("account isolation fixture")
	}
	deny(proxy)
	change("main", "start")
	test(t, proxy, 'm')
}
