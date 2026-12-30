package sub

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mhsanaei/3x-ui/v2/database"
	"github.com/mhsanaei/3x-ui/v2/database/model"
	"github.com/mhsanaei/3x-ui/v2/xray"
)

func singSubscription(t *testing.T) *SubClashService {
	t.Helper()
	if err := database.InitDB(filepath.Join(t.TempDir(), "client.db")); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { database.CloseDB() })
	for i, name := range []string{"edge", "exit"} {
		in := model.Inbound{UserId: 1, Tag: name, Remark: name, Protocol: model.VLESS, Port: 443 + i, Enable: true,
			Settings:       `{"clients":[{"email":"` + name + `","subId":"current","enable":true,"id":"` + testUUID + `","totalGB":64},{"email":"other-` + name + `","subId":"other","enable":true,"id":"never-share"}]}`,
			StreamSettings: `{"network":"ws","wsSettings":{"host":"edge.example","path":"/ws"},"security":"tls","tlsSettings":{"serverName":"edge.example","certificates":[{"key":["server-only"]}]}}`}
		if err := database.GetDB().Create(&in).Error; err != nil {
			t.Fatal(err)
		}
		if err := database.GetDB().Create(&xray.ClientTraffic{InboundId: in.Id, Email: name, Enable: true, Up: 7, Down: 4, Total: 64}).Error; err != nil {
			t.Fatal(err)
		}
	}
	return NewSubClashService(NewSubService(false, "-ieo"))
}

func TestSingBoxSourceKeepsLegacyClash(t *testing.T) {
	s := singSubscription(t)
	body, h, e := s.GetClash("current", "host.example")
	if e != nil || !strings.Contains(body, "type: vless") || strings.Contains(body, "never-share") || strings.Contains(body, "server-only") || h != "upload=14; download=8; total=128; expire=0" {
		t.Fatal("unexpected legacy Clash response", h, e)
	}
	if json.Valid([]byte(body)) {
		t.Fatal("legacy Clash must stay YAML")
	}
}

func singCheck(t *testing.T, body string) {
	t.Helper()
	bin := os.Getenv("SING_BOX_BINARY")
	if bin == "" {
		return
	}
	cmd := exec.Command(bin, "check", "-c", "/dev/stdin")
	cmd.Stdin = strings.NewReader(body)
	if log, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("sing-box check: %v %s", err, log)
	}
}

func TestSingBoxExport(t *testing.T) {
	s := singSubscription(t)
	p := parseProfiles(`[{"name":"both","strategy":"leastPing"},{"name":"chain","chain":"edge"},{"name":"one","inbounds":["edge"]}]`)
	if len(p) != 3 {
		t.Fatal("profile decode")
	}
	for i := range p {
		body, header, err := s.GetSingBox("current", "host.example", &p[i])
		if err != nil || !json.Valid([]byte(body)) || strings.Contains(body, "never-share") || strings.Contains(body, "server-only") {
			t.Fatalf("profile %d, invalid or leaked config: %v", i, err)
		}
		var cfg struct {
			Outbounds []struct {
				Tag, Type, Detour string
				Outbounds         []string
			}
			Inbounds []struct{ Listen string }
		}
		if err = json.Unmarshal([]byte(body), &cfg); err != nil || len(cfg.Inbounds) != 1 || cfg.Inbounds[0].Listen != "127.0.0.1" || len(cfg.Outbounds) < 3 {
			t.Fatal(i, err)
		}
		choices := cfg.Outbounds[0].Outbounds
		switch i {
		case 0:
			if len(choices) != 3 || choices[0] != "auto" || header != "upload=14; download=8; total=128; expire=0" {
				t.Fatal(choices, header)
			}
		case 1:
			if len(choices) != 1 || choices[0] != "exit-exit" {
				t.Fatal(choices)
			}
			for _, n := range cfg.Outbounds {
				if n.Tag == choices[0] && n.Detour != "edge-edge" {
					t.Fatal("missing detour")
				}
			}
		case 2:
			if len(choices) != 1 || header != "upload=7; download=4; total=64; expire=0" {
				t.Fatal(choices, header)
			}
		}
		singCheck(t, body)
	}
	if err := database.GetDB().Model(&xray.ClientTraffic{}).Where("email=?", "edge").Update("up", 64).Error; err != nil {
		t.Fatal(err)
	}
	for i := 1; i < 3; i++ {
		if b, _, _ := s.GetSingBox("current", "host.example", &p[i]); b != "" {
			t.Fatal("depleted credential or chain bypass")
		}
	}
}

func TestSingBoxProtocols(t *testing.T) {
	proxies := []map[string]any{
		{"name": "V", "type": "vmess", "uuid": testUUID, "cipher": "auto", "network": "grpc"},
		{"name": "H", "type": "hysteria2", "password": "a", "obfs": "salamander", "obfs-password": "secret"},
		{"name": "SS", "type": "ss", "network": "tcp", "cipher": "chacha20-ietf-poly1305", "password": "test"},
		{"name": "T", "type": "trojan", "network": "ws", "ws-opts": map[string]any{"v2ray-http-upgrade": true, "headers": map[string]any{"Host": "example.org"}}, "tls": true, "password": "test"},
		{"name": "TUIC", "type": "tuic", "uuid": testUUID, "password": "test", "udp-relay-mode": "native", "congestion-controller": "bbr", "alpn": []string{"h3"}},
		{"name": "R", "type": "vless", "uuid": testUUID, "tls": true, "servername": "example.org", "client-fingerprint": "chrome", "reality-opts": map[string]any{"public-key": "9tvlUUoXmM9ohe92pTQr6Kai7IhJUdFRbk_J_h99rEs", "short-id": "ab"}},
		{"name": "WG", "type": "wireguard", "private-key": profileKey(), "public-key": profileKey(), "ip": "10.0.0.2", "allowed-ips": []string{"0.0.0.0/0", "::/0"}, "reserved": []int{12, 34, 56}},
	}
	for _, m := range proxies {
		m["server"], m["port"] = "192.0.2.1", 443
		if singNode(m) == nil {
			t.Fatal(m["type"])
		}
	}
	cfg, err := singConfig(proxies, nil)
	if err != nil {
		t.Fatal(err)
	}
	data, err := json.Marshal(cfg)
	if err != nil || !strings.Contains(string(data), `"endpoints":[`) {
		t.Fatal(err)
	}
	singCheck(t, string(data))
	for _, key := range []string{"fingerprint", "name-cert-verify", "plugin", "encryption", "network"} {
		m := cloneMap(proxies[0])
		m[key] = "unsupported"
		if singNode(m) != nil {
			t.Fatal("silently removed", key)
		}
	}
	for _, key := range []string{"client-fingerprint", "reality-opts"} {
		m := cloneMap(proxies[5])
		if key == "client-fingerprint" {
			m[key] = "bad"
		} else {
			m[key] = map[string]any{"public-key": "invalid"}
		}
		if singNode(m) != nil {
			t.Fatal("invalid TLS option", key)
		}
	}
	exit := cloneMap(proxies[6])
	exit["name"], exit["dialer-proxy"], exit["private-key"] = "exit", "WG", profileKey()
	cfg, err = singConfig([]map[string]any{proxies[6], exit}, &parseProfiles(`[{"name":"lab","warp":"wow"}]`)[0])
	if err != nil {
		t.Fatal(err)
	}
	eps := cfg["endpoints"].([]map[string]any)
	out := cfg["outbounds"].([]map[string]any)
	if eps[1]["detour"] != "wg-entry" || out[2]["tag"] != "wg-entry" || out[2]["outbounds"].([]string)[0] != "WG" || len(out[0]["outbounds"].([]string)) != 1 || out[0]["outbounds"].([]string)[0] != "exit" {
		t.Fatal("WireGuard detour must be a fixed selector, not another endpoint")
	}
	proxies[6]["amnezia-wg-option"] = map[string]any{"jc": 1}
	if singNode(proxies[6]) != nil {
		t.Fatal("AWG must not downgrade to WG")
	}
}

func TestSingBoxVMessCipher(t *testing.T) {
	for tls, want := range map[bool]string{true: "aes-128-gcm", false: "auto"} {
		n := singNode(map[string]any{"type": "vmess", "server": "e.example", "port": 443, "uuid": testUUID, "cipher": "auto", "network": "tcp", "tls": tls})
		if n["security"] != want {
			t.Error(tls, n)
		}
	}
}
