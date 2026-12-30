package service

import (
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mhsanaei/3x-ui/v2/coremgr"
	"github.com/mhsanaei/3x-ui/v2/database"
	"github.com/mhsanaei/3x-ui/v2/database/model"
	"github.com/mhsanaei/3x-ui/v2/logger"
	"github.com/mhsanaei/3x-ui/v2/xray"
	"github.com/op/go-logging"
)

const testVPNSelection = `{"provider":"custom","method":"socks5","server":"fixture","account":"work"}`

func TestInboundVPNStorage(t *testing.T) {
	logger.InitLogger(logging.CRITICAL)
	root := t.TempDir()
	if err := database.InitDB(filepath.Join(root, "test.db")); err != nil {
		t.Fatal(err)
	}
	defer database.CloseDB()
	i := coremgr.Instance{Kind: coremgr.VPN, Name: "fixture", Version: "v1.14.12", Port: 12991, Options: map[string]string{"provider": "custom", "method": "socks5", "account": "work", "profile": "socks5://127.0.0.1:19091"}}
	b, _ := json.Marshal([]coremgr.Instance{i})
	if err := os.WriteFile(filepath.Join(root, "instances.json"), b, 0600); err != nil {
		t.Fatal(err)
	}
	m, err := coremgr.New(root)
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	old := activeCores.Swap(&coreRuntime{manager: m})
	defer activeCores.Store(old)
	s := InboundService{}
	in := model.Inbound{UserId: 1, Tag: "inbound-29001", Protocol: model.VLESS, Port: 29001, Settings: `{"clients":[]}`, VPNProfile: testVPNSelection}
	if _, _, err = s.AddInbound(&in); err != nil {
		t.Fatal(err)
	}
	if err = checkInboundVPNUse(m, "delete", i); err == nil {
		t.Fatal("deleted referenced server")
	}
	i.Options["account"] = "another"
	if err = checkInboundVPNUse(m, "edit", i); err == nil {
		t.Fatal("changed referenced account")
	}
	if _, _, err = s.UpdateInbound(&model.Inbound{Id: in.Id, Port: in.Port, Protocol: in.Protocol, Settings: in.Settings}); err != nil {
		t.Fatal(err)
	}
	saved, err := s.GetInbound(in.Id)
	if err != nil || saved.VPNProfile != testVPNSelection {
		t.Fatal("old client lost VPN selection", err)
	}
	if raw, err := (&XrayService{}).buildXrayConfig(); err != nil || strings.Contains(string(raw.OutboundConfigs), "~panel-vpn-") {
		t.Fatal("disabled route applied", err)
	}
	if restart, err := s.SetInboundEnable(in.Id, true); err != nil || !restart {
		t.Fatal("listener could start before VPN", err)
	}
	if raw, err := (&XrayService{}).buildXrayConfig(); err != nil || !strings.Contains(string(raw.OutboundConfigs), "~panel-vpn-1") {
		t.Fatal("no Xray route", err)
	}
	sing, users := singFixture(t, "mixed", map[string]any{}, nil)
	sing.VPNProfile = testVPNSelection
	if raw, err := SingConfig(sing, users, "check"); err != nil || !strings.Contains(raw, "~panel-vpn") {
		t.Fatal("no sing-box route", err)
	}
	if i, err := singInstance(sing, users, "check", previewVPNPort); err != nil || !strings.Contains(i.Options["config"], `"server_port":1,`) {
		t.Fatal("a preview opened a listener", err)
	}
	collision, clients := singFixture(t, "mixed", map[string]any{}, map[string]any{"outbounds": []any{map[string]any{"type": "direct", "tag": "~panel-vpn"}}})
	collision.VPNProfile = testVPNSelection
	if _, err := SingConfig(collision, clients, "check"); err == nil || !strings.Contains(err.Error(), "unique tag") {
		t.Fatal("injected tag shadowed", err)
	}
	sing.VPNProfile = `{"provider":"gone"}`
	if raw, err := SingConfig(sing, users, "check"); err != nil || !strings.Contains(raw, `"action":"reject"`) || strings.Contains(raw, "~panel-vpn") {
		t.Fatal("sing-box stale route", err)
	}
	saved.Revision = ""
	saved.VPNProfile = `{"provider":"gone"}`
	if _, _, err = s.UpdateInbound(saved); err == nil {
		t.Fatal("selected missing provider")
	}
	saved.ClearVPN = true
	if _, _, err = s.UpdateInbound(saved); err != nil {
		t.Fatal(err)
	}
	saved, err = s.GetInbound(in.Id)
	if err != nil || saved.VPNProfile != "" || checkInboundVPNUse(m, "delete", i) != nil {
		t.Fatal("cannot clear VPN", err)
	}
}

func TestInboundVPNRules(t *testing.T) {
	for _, raw := range []string{`{"outbounds":[{"protocol":"freedom","tag":"~panel-vpn-deny"}]}`, `{"outbounds":[{"protocol":"freedom","tag":"direct"}],"routing":{"script":"routing.lua"}}`, `{"outbounds":[]}`, `{"outbounds":[{"protocol":"freedom","tag":"direct"}],"routing":{"balancers":[{"selector":["~panel"]}]}}`} {
		if validateVPNTemplate(raw) == nil {
			t.Fatal("unsafe template accepted", raw)
		}
	}
	x := xray.Config{OutboundConfigs: []byte(`[{"protocol":"freedom","tag":"direct"},{"protocol":"blackhole","tag":"block"}]`), RouterConfig: []byte(`{"rules":[{"inboundTag":["api"],"outboundTag":"api"},{"ip":["geoip:private"],"outboundTag":"block"},{"network":"tcp,udp","outboundTag":"direct"}]}`)}
	if err := injectXrayVPN(&x, []*model.Inbound{{Enable: true, Id: 6, Tag: "selected", VPNProfile: "fixture"}}, func(string) int { return 12991 }); err != nil {
		t.Fatal(err)
	}
	var route struct {
		Rules []struct {
			Network, OutboundTag string
			InboundTag           []string
		}
	}
	if err := json.Unmarshal(x.RouterConfig, &route); err != nil {
		t.Fatal(err)
	}
	r := route.Rules
	if len(r) != 5 || r[0].OutboundTag != "api" || r[1].OutboundTag != "block" || r[2].Network != "tcp" || r[2].OutboundTag != "~panel-vpn-6" || r[3].OutboundTag != "~panel-vpn-deny" || r[3].Network != "" || len(r[3].InboundTag) != 1 || r[3].InboundTag[0] != "selected" || r[4].OutboundTag != "direct" {
		t.Fatalf("bad VPN order: %+v", r)
	}
	cfg := map[string]any{}
	if err := injectSingVPN(cfg, "selected", 12991, false); err != nil {
		t.Fatal(err)
	}
	rules := cfg["route"].(map[string]any)["rules"].([]any)
	if cfg["outbounds"].([]any)[0].(map[string]any)["type"] != "direct" || rules[0].(map[string]any)["network"] != "tcp" || rules[1].(map[string]any)["action"] != "reject" || rules[1].(map[string]any)["inbound"] != "selected" {
		t.Fatal(cfg)
	}
}

func TestInboundVPNTransfer(t *testing.T) {
	proxy, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer proxy.Close()
	go func() {
		for {
			c, err := proxy.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				c.SetDeadline(time.Now().Add(2 * time.Second))
				var buf [512]byte
				if _, err := io.ReadFull(c, buf[:2]); err != nil {
					return
				}
				if _, err := io.ReadFull(c, buf[:buf[1]]); err != nil {
					return
				}
				c.Write([]byte{5, 0})
				if _, err := io.ReadFull(c, buf[:10]); err != nil {
					return
				}
				c.Write([]byte{5, 0, 0, 1, 127, 0, 0, 1, 0, 0})
				if n, _ := c.Read(buf[:]); n > 0 {
					io.WriteString(c, "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 3\r\n\r\nvpn")
				}
			}()
		}
	}()
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "direct") }))
	defer origin.Close()
	for _, engine := range []string{"xray", "sing-box"} {
		t.Run(engine, func(t *testing.T) {
			binary := os.Getenv("POLICY_XRAY_BINARY")
			if engine == "sing-box" {
				binary = os.Getenv("SING_BOX_BINARY")
			}
			if binary == "" {
				t.Skip("requires verified executable")
			}
			port := proxy.Addr().(*net.TCPAddr).Port
			cfg := map[string]any{}
			var listeners []any
			var inputs []*model.Inbound
			for n, profile := range []string{"selected", "missing", ""} {
				p, e := findAvailablePort()
				if e != nil {
					t.Fatal(e)
				}
				tag := fmt.Sprintf("inbound-%d", p)
				inputs = append(inputs, &model.Inbound{Id: n + 1, Port: p, Tag: tag, Enable: true, VPNProfile: profile})
				if engine == "xray" {
					listeners = append(listeners, map[string]any{"listen": "127.0.0.1", "port": p, "tag": tag, "protocol": "socks", "settings": map[string]any{"auth": "noauth", "udp": true}})
				} else {
					listeners = append(listeners, map[string]any{"listen": "127.0.0.1", "listen_port": p, "tag": tag, "type": "socks"})
				}
			}
			cfg["inbounds"] = listeners
			var data []byte
			var resolver *net.UDPConn
			source := "stdin"
			if engine == "xray" {
				source = "stdin:"
				raw, _ := json.Marshal(cfg)
				var x xray.Config
				if err := json.Unmarshal(raw, &x); err != nil {
					t.Fatal(err)
				}
				x.OutboundConfigs = []byte(`[{"protocol":"freedom","tag":"direct","settings":{"firewall":[{"action":"allow","ip":["127.0.0.1/32"]},{"action":"block"}]}},{"protocol":"blackhole","tag":"deny"}]`)
				resolver, err = net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
				if err != nil {
					t.Fatal(err)
				}
				defer resolver.Close()
				x.DNSConfig = []byte(fmt.Sprintf(`{"servers":[{"address":"127.0.0.1","port":%d}]}`, resolver.LocalAddr().(*net.UDPAddr).Port))
				x.RouterConfig = []byte(`{"domainStrategy":"IPOnDemand","rules":[{"type":"field","ip":["192.0.2.0/24"],"outboundTag":"deny"},{"type":"field","network":"tcp,udp","outboundTag":"direct"}]}`)
				if err := injectXrayVPN(&x, inputs, func(raw string) int {
					if raw == "selected" {
						return port
					}
					return 0
				}); err != nil {
					t.Fatal(err)
				}
				data, _ = json.Marshal(x)
			} else {
				cfg["outbounds"] = []any{map[string]string{"tag": "direct", "type": "direct"}}
				cfg["route"] = map[string]any{"final": "direct"}
				if err := injectSingVPN(cfg, inputs[0].Tag, port, false); err != nil {
					t.Fatal(err)
				}
				if err := injectSingVPN(cfg, inputs[1].Tag, 0, false); err != nil {
					t.Fatal(err)
				}
				data, _ = json.Marshal(cfg)
			}
			cmd := exec.CommandContext(t.Context(), binary, "run", "-c", source)
			cmd.Dir = t.TempDir()
			cmd.Stdin = strings.NewReader(string(data))
			if err := cmd.Start(); err != nil {
				t.Fatal(err)
			}
			defer func() { cmd.Process.Kill(); cmd.Wait() }()
			if err := waitForPort(t.Context(), inputs[0].Port, 3*time.Second); err != nil {
				t.Fatal(err)
			}
			testInboundVPNUDP(t, inputs)
			if resolver != nil {
				for _, index := range []int{0, 2} {
					u := url.URL{Scheme: "socks5", Host: fmt.Sprintf("127.0.0.1:%d", inputs[index].Port)}
					client := http.Client{Timeout: 300 * time.Millisecond, Transport: &http.Transport{DisableKeepAlives: true, Proxy: http.ProxyURL(&u)}}
					if resp, _ := client.Get(fmt.Sprintf("http://listener%d.test/", index)); resp != nil {
						resp.Body.Close()
						t.Fatal("unexpected DNS response")
					}
					resolver.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
					var buf [1024]byte
					n, _, err := resolver.ReadFromUDP(buf[:])
					if (index == 0 && err == nil) || (index == 2 && (err != nil || !strings.Contains(string(buf[:n]), "listener2"))) {
						t.Fatal("unexpected local DNS lookup", index, n, err)
					}
				}
			}
			for n, want := range []string{"vpn", "", "direct"} {
				u := url.URL{Scheme: "socks5", Host: fmt.Sprintf("127.0.0.1:%d", inputs[n].Port)}
				client := http.Client{Timeout: time.Second, Transport: &http.Transport{DisableKeepAlives: true, Proxy: http.ProxyURL(&u)}}
				res, e := client.Get(origin.URL)
				got := ""
				if e == nil {
					body, _ := io.ReadAll(res.Body)
					res.Body.Close()
					got = string(body)
				}
				if got != want {
					t.Errorf("%d got %q want %q (%v)", n, got, want, e)
				}
			}
		})
	}
}

// Only the unselected listener may deliver a UDP datagram to this origin.
func testInboundVPNUDP(t *testing.T, inputs []*model.Inbound) {
	t.Helper()
	sink, e := net.ListenPacket("udp4", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	defer sink.Close()
	p := sink.LocalAddr().(*net.UDPAddr).Port
	for i, in := range inputs {
		u := openVPNUDP(t, in.Port)
		if _, e = u.Write([]byte{0, 0, 0, 1, 127, 0, 0, 1, byte(p >> 8), byte(p), byte(i)}); e != nil {
			t.Fatal(e)
		}
	}
	sink.SetReadDeadline(time.Now().Add(time.Second))
	var data [32]byte
	if n, _, e := sink.ReadFrom(data[:]); e != nil || n != 1 || data[0] != 2 {
		t.Fatal("expected only unselected UDP", e, data[:n])
	}
	sink.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
	if n, _, e := sink.ReadFrom(data[:]); e == nil {
		t.Fatal("unexpected UDP", data[:n])
	}
}

func openVPNUDP(t *testing.T, port int) *net.UDPConn {
	t.Helper()
	c, e := net.DialTimeout("tcp4", fmt.Sprintf("127.0.0.1:%d", port), time.Second)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { c.Close() })
	c.SetDeadline(time.Now().Add(time.Second))
	var b [10]byte
	c.Write([]byte{5, 1, 0})
	if _, e = io.ReadFull(c, b[:2]); e != nil || b[1] != 0 {
		t.Fatal("SOCKS greeting", e, b)
	}
	c.Write([]byte{5, 3, 0, 1, 0, 0, 0, 0, 0, 0})
	if _, e = io.ReadFull(c, b[:]); e != nil || b[1] != 0 || b[3] != 1 {
		t.Fatal("SOCKS UDP associate", e, b)
	}
	u, e := net.DialUDP("udp4", nil, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: int(b[8])*256 + int(b[9])})
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { u.Close() })
	return u
}

func TestInboundVPNPreRouteDNS(t *testing.T) {
	const raw = `{"outbounds":[{"protocol":"freedom","tag":"direct"},{"protocol":"blackhole","tag":"deny"}],"routing":{"domainStrategy":"IPOnDemand","rules":[{"ip":["192.0.2.0/24"],"outboundTag":"deny"}]}}`
	if validateVPNTemplate(raw) == nil {
		t.Fatal("pre-route DNS accepted")
	}
	if err := validateVPNTemplate(strings.Replace(raw, "IPOnDemand", "IPIfNonMatch", 1)); err != nil {
		t.Fatal(err)
	}
	var cfg xray.Config
	if err := json.Unmarshal([]byte(raw), &cfg); err != nil {
		t.Fatal(err)
	}
	if err := injectXrayVPN(&cfg, []*model.Inbound{{Tag: "vpn", Enable: true, VPNProfile: testVPNSelection}, {Tag: "other", Enable: true}}, func(string) int { return 12991 }); err != nil {
		t.Fatal(err)
	}
	var result struct {
		DomainStrategy string
		Rules          []struct {
			InboundTag, Domain []string
			OutboundTag        string
		}
	}
	if err := json.Unmarshal(cfg.RouterConfig, &result); err != nil {
		t.Fatal(err)
	}
	if result.DomainStrategy != "IPOnDemand" || len(result.Rules) != 4 || strings.Join(result.Rules[0].InboundTag, ",") != "vpn" || len(result.Rules[0].Domain) != 1 || result.Rules[0].OutboundTag != "~panel-vpn-deny" || result.Rules[1].OutboundTag != "deny" {
		t.Fatal("unsafe legacy guard", result)
	}
}

func TestVPNNeedsTheUserspaceDatapath(t *testing.T) {
	in := &model.Inbound{Protocol: model.AmneziaWG, VPNProfile: testVPNSelection, Settings: `{"server":{"kernelMode":true}}`}
	if checkVPNDatapath(in) == nil {
		t.Fatal("the kernel datapath ignores the VPN")
	}
	in.Settings = `{"server":{}}`
	if err := checkVPNDatapath(in); err != nil {
		t.Fatal(err)
	}
}
