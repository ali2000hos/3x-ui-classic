package service

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/mhsanaei/3x-ui/v2/database/model"
)

func singFixture(t *testing.T, typ string, listener map[string]any, fields map[string]any) (*model.Inbound, []model.Client) {
	t.Helper()
	listener["type"] = typ
	cfg := map[string]any{"inbounds": []any{listener}, "outbounds": []any{map[string]any{"type": "direct", "tag": "direct"}}}
	for k, v := range fields {
		cfg[k] = v
	}
	var clients []model.Client
	if !singUnaccounted(typ) {
		clients = []model.Client{{ID: uuid.NewString(), Password: base64.StdEncoding.EncodeToString([]byte(uuid.NewString()[:16])), Email: "profile@example.test", Enable: true}}
	}
	raw, e := json.Marshal(singSettings{Clients: clients, APIPort: 19763, Config: cfg})
	if e != nil {
		t.Fatal(e)
	}
	return &model.Inbound{Listen: "127.0.0.1", Port: 19880, Tag: "managed", Settings: string(raw)}, clients
}

// The live tests reach their own servers on loopback, so they take the documented opt-out.
var singAllowPrivate = map[string]any{"route": map[string]any{"rules": []any{map[string]any{"ip_is_private": true, "outbound": "direct"}}}}

func TestSingPrivateGuard(t *testing.T) {
	type obj = map[string]any
	rules := func(vpn string, fields obj) (out []string) {
		in, u := singFixture(t, "mixed", obj{}, fields)
		in.VPNProfile = vpn
		raw, err := SingConfig(in, u, "hidden")
		if err != nil {
			t.Fatal(err)
		}
		var cfg struct {
			Route struct {
				Rules []struct {
					Action, Outbound, Server string
					Domain                   any
					Private                  bool `json:"ip_is_private"`
					Connect                  bool `json:"udp_connect"`
				}
			}
		}
		if err = json.Unmarshal([]byte(raw), &cfg); err != nil {
			t.Fatal(err)
		}
		for _, r := range cfg.Route.Rules {
			row := r.Action + r.Outbound + r.Server
			if r.Domain != nil {
				row += "?"
			}
			if r.Private {
				row += "!"
			}
			if r.Connect {
				row += "+"
			}
			out = append(out, row)
		}
		return out
	}
	hop := obj{"type": "socks", "tag": "hop", "server": "192.0.2.1", "server_port": 1080}
	direct := obj{"type": "direct", "tag": "direct"}
	dns := obj{"servers": []any{obj{"type": "local", "tag": "own"}}}
	for name, tc := range map[string]struct {
		vpn    string
		fields obj
		want   string
	}{
		"default":  {"", nil, "reject! resolve reject! route-options+"},
		"resolver": {"", obj{"dns": dns, "route": obj{"default_domain_resolver": obj{"server": "own"}}}, "reject! resolveown reject! route-options+"},
		"chain":    {"", obj{"outbounds": []any{hop, direct}}, "reject!"},
		"mixed":    {"", obj{"outbounds": []any{hop, direct}, "route": obj{"rules": []any{obj{"action": "sniff"}, obj{"domain": "a.test", "outbound": "direct"}, obj{"domain": "b.test", "outbound": "hop"}}}}, "reject! sniff resolve? reject! direct?+ hop?"},
		"group":    {"", obj{"outbounds": []any{obj{"type": "urltest", "tag": "auto", "outbounds": []any{"hop", "direct"}}, hop, direct}}, "reject! resolve reject! route-options+"},
		"override": {"", obj{"outbounds": []any{hop, direct}, "route": obj{"rules": []any{obj{"outbound": "direct", "override_address": "127.0.0.1", "inbound": "managed"}}}}, "reject! direct+"},
		"vpn":      {`{"provider":"gone"}`, nil, "reject! reject"},
		"own rule": {"", singAllowPrivate, "direct!"},
		"nested":   {"", obj{"route": obj{"rules": []any{obj{"type": "logical", "mode": "and", "rules": []any{obj{"ip_is_private": true}}, "action": "reject"}}}}, "reject"},
	} {
		if got := strings.Join(rules(tc.vpn, tc.fields), " "); got != tc.want {
			t.Errorf("%s: %q, want %q", name, got, tc.want)
		}
	}
	plain, clients := singFixture(t, "mixed", obj{}, nil)
	if raw, err := SingConfig(plain, clients, "hidden"); err != nil || !strings.Contains(raw, "198.18.0.0/15") {
		t.Error("a range sing-box does not count as private stays open:", err)
	}
	in, u := singFixture(t, "redirect", obj{}, nil)
	if raw, err := SingConfig(in, u, "hidden"); err != nil || strings.Contains(raw, "ip_is_private") {
		t.Error("changed an inbound without accounts", err)
	}
}

func TestSingConfigSafety(t *testing.T) {
	if ValidateSingOutbounds([]any{map[string]any{"tag": "proxy", "type": "ssh", "private_key_path": "/tmp/key"}}) == nil || ValidateSingOutbounds([]any{map[string]any{"tag": "proxy", "type": "socks"}}) != nil {
		t.Fatal("outbound import validation")
	}

	for _, test := range []struct{ name, extra string }{
		{"api", `"experimental":{"clash_api":{"secret":"override"}}`},
		{"commands", `"outbounds":[{"type":"tor","tag":"external"}]`},
		{"system", `"endpoints":[{"type":"wireguard","tag":"wg","system":true}]`},
		{"private file", `"dns":{"servers":[{"type":"hosts","tag":"hosts","path":"/tmp/hosts"}]}`},
		{"alternate casing", `"endpoints":[{"type":"openconnect","tag":"oc","csd":{"WRAPPER_PATH":"test"}}]`},
		{"credentials", `"outbounds":[{"type":"ssh","tag":"remote","private_key_path":"/tmp/key"}]`},
		{"route", `"route":{"rules":[{"type":"logical","rules":[{"inbound":["missing"]}]}]}`},
		{"dns", `"dns":{"rules":[{"type":"logical","rules":[{"server":"missing"}]}]}`},
		{"resolver", `"outbounds":[{"tag":"remote","type":"socks","domain_resolver":{"server":"missing"}}]`},
		{"tag", `"endpoints":[{"type":"openconnect","tag":"managed"}]`},
		{"loop", `"outbounds":[{"type":"urltest","tag":"one","outbounds":["two"]},{"type":"selector","tag":"two","outbounds":["one"]}]`},
		{"renamed client", `"route":{"rules":[{"auth_user":"removed"}]}`},
		{"unknown", `"outbounds":[{"type":"selector","tag":"one","outbounds":["missing"]}]`},
		{"reserved", `"endpoints":[{"type":"wireguard","tag":"wg","listen_port":16001}]`},
	} {
		t.Run(test.name, func(t *testing.T) {
			var fields map[string]any
			if json.Unmarshal([]byte("{"+test.extra+"}"), &fields) != nil {
				t.Fatal("invalid fixture")
			}
			in, u := singFixture(t, "mixed", map[string]any{}, fields)
			if _, err := SingConfig(in, u, "hidden"); err == nil {
				t.Fatal("unsafe config accepted")
			}
		})
	}
	in, u := singFixture(t, "mixed", map[string]any{"users": []any{map[string]string{"username": "foreign"}}, "tag": "foreign", "listen": "0.0.0.0", "listen_port": 80}, nil)
	body, err := SingConfig(in, u, "hidden")
	if err != nil || strings.Contains(body, "foreign") || !strings.Contains(body, "127.0.0.1:19763") || !strings.Contains(body, `"listen_port":19880`) || !strings.Contains(body, `"disabled":true`) {
		t.Fatal("unmanaged settings", err)
	}
	for _, users := range [][]model.Client{nil, append(u, u...)} {
		if _, err := SingConfig(in, users, "hidden"); err == nil {
			t.Fatal("invalid account isolation")
		}
	}
	for _, field := range []string{"auto_route", "auto_redirect", "set_system_proxy"} {
		in, u := singFixture(t, "tun", map[string]any{field: true}, nil)
		if _, err := SingConfig(in, u, "hidden"); err == nil {
			t.Fatal("network changes allowed")
		}
	}
	in, u = singFixture(t, "redirect", map[string]any{}, map[string]any{"services": []any{map[string]any{"type": "derp", "tag": "relay", "listen_port": 12443, "stun": 13478, "tls": singTestTLS(t)}}})
	if ports, err := SingExtraPorts(in.Settings); err != nil || ports != "12443,13478" {
		t.Fatal("missing port", ports, err)
	}
	if _, err := SingConfig(in, u, "hidden"); err != nil {
		t.Fatal(err)
	}
}

func singTestTLS(t *testing.T) map[string]any {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	cert := x509.Certificate{SerialNumber: big.NewInt(2), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), DNSNames: []string{"example.org"}}
	raw, err := x509.CreateCertificate(rand.Reader, &cert, &cert, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return map[string]any{"enabled": true, "certificate": string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: raw})), "key": string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))}
}

func TestSingConfigNative(t *testing.T) {
	tls := singTestTLS(t)
	for typ, opts := range map[string]map[string]any{
		"mixed": {}, "socks": {}, "http": {}, "tun": {"address": []string{"192.0.2.1/30"}}, "redirect": {}, "tproxy": {},
		"vless": {}, "vmess": {}, "trojan": {"tls": tls}, "anytls": {"tls": tls}, "naive": {"tls": tls},
		"snell": {"version": 6, "psk": uuid.NewString()}, "shadowtls": {"version": 3, "handshake": map[string]any{"server": "example.org", "server_port": 443}},
		"hysteria": {"up_mbps": 18, "down_mbps": 16, "tls": tls}, "hysteria2": {"tls": tls}, "tuic": {"tls": tls},
		"shadowsocks": {"method": "2022-blake3-aes-128-gcm", "password": base64.StdEncoding.EncodeToString([]byte(uuid.NewString()[:16]))},
	} {
		t.Run(typ, func(t *testing.T) {
			in, clients := singFixture(t, typ, opts, nil)
			if err := ValidateSingUsers(in.Settings); err != nil {
				t.Fatal(err)
			}
			checkSingNative(t, in, clients)
		})
	}
	tok, _ := json.Marshal(map[string]string{"a": uuid.NewString(), "t": uuid.NewString(), "s": base64.StdEncoding.EncodeToString([]byte(uuid.NewString()[:32]))})
	t.Run("cloudflared", func(t *testing.T) {
		in, u := singFixture(t, "cloudflared", map[string]any{"token": base64.StdEncoding.EncodeToString(tok)}, nil)
		checkSingNative(t, in, u)
	})
	for typ, endpoint := range map[string]map[string]any{
		"wireguard":      {"address": []string{"192.0.2.1/32"}, "private_key": base64.StdEncoding.EncodeToString([]byte(uuid.NewString()[:32])), "peers": []any{map[string]any{"address": "192.0.2.2", "port": 19890, "allowed_ips": []string{"0.0.0.0/0"}, "public_key": base64.StdEncoding.EncodeToString([]byte(uuid.NewString()[:32]))}}},
		"openconnect":    {"server": "192.0.2.1", "username": "local", "password": uuid.NewString()},
		"openvpn-client": {"server": "192.0.2.1", "server_port": 1194, "mode": "tls", "tls": map[string]any{"certificate": tls["certificate"]}},
		"tailscale":      {"ephemeral": true, "hostname": "test-node"},
		"derp":           {"listen": "127.0.0.1", "listen_port": 19443, "stun": 19444, "tls": tls},
	} {
		t.Run(typ, func(t *testing.T) {
			endpoint["tag"] = "test"
			endpoint["type"] = typ
			section := "endpoints"
			if typ == "derp" {
				section = "services"
			}
			in, clients := singFixture(t, "redirect", map[string]any{}, map[string]any{section: []any{endpoint}})
			checkSingNative(t, in, clients)
		})
	}
	t.Run("route", func(t *testing.T) {
		var fields map[string]any
		if err := json.Unmarshal([]byte(`{
 "outbounds":[{"type":"direct","tag":"direct"},{"type":"ssh","server":"192.0.2.4","server_port":22,"user":"local","tag":"ssh"},{"type":"urltest","tag":"auto","outbounds":["direct","ssh"]}],
 "dns":{"servers":[{"type":"https","tag":"doh","server":"192.0.2.1","path":"/dns-query"},{"type":"h3","tag":"http3","server":"192.0.2.2"},{"type":"quic","tag":"doq","server":"192.0.2.3"},{"type":"tls","tag":"dot","server":"192.0.2.5"},{"type":"fakeip","tag":"fake","inet4_range":"198.18.0.0/15"}],"final":"doh"},
 "route":{"default_domain_resolver":"doh","rules":[{"type":"logical","mode":"and","rules":[{"inbound":"managed"},{"network":"tcp"}],"outbound":"direct"}],"final":"auto"}
 }`), &fields); err != nil {
			t.Fatal(err)
		}
		in, u := singFixture(t, "socks", map[string]any{}, fields)
		checkSingNative(t, in, u)
	})
}

func checkSingNative(t *testing.T, in *model.Inbound, clients []model.Client) {
	t.Helper()
	body, err := SingConfig(in, clients, uuid.NewString())
	if err != nil {
		t.Fatal(err)
	}
	bin := os.Getenv("SING_BOX_BINARY")
	if bin == "" {
		return
	}
	ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, bin, "check", "-D", t.TempDir(), "-c", "stdin")
	cmd.Stdin = strings.NewReader(body)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("official check: %v %s", err, out)
	}
}
