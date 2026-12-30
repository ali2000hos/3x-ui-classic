package coremgr

import (
	"encoding/json"
	"fmt"
	"github.com/mhsanaei/3x-ui/v2/internal/util/wireguard"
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
)

func providerTestWG(t *testing.T, port int) (string, map[string]any) {
	t.Helper()
	priv, pub, err := wireguard.GenerateWireguardKeypair()
	if err != nil {
		t.Fatal(err)
	}
	secret, peer, err := wireguard.GenerateWireguardKeypair()
	if err != nil {
		t.Fatal(err)
	}
	psk, err := wireguard.GenerateWireguardPSK()
	if err != nil {
		t.Fatal(err)
	}
	raw := fmt.Sprintf(`[Interface]
PrivateKey = %s
Address = 172.16.0.2/32
MTU = 1320
DNS = 172.16.0.1, 1.1.1.1
[Peer]
PublicKey = %s
PresharedKey = %s
AllowedIPs = 0.0.0.0/0
Endpoint = 127.0.0.1:%d
PersistentKeepalive = 25
`, priv, peer, psk, port)
	server := map[string]any{"type": "wireguard", "tag": "in", "listen_port": port, "address": []string{"172.16.0.1/32"}, "private_key": secret, "peers": []any{map[string]any{"public_key": pub, "pre_shared_key": psk, "allowed_ips": []string{"172.16.0.2/32"}}}}
	return raw, server
}

func providerTestOVPN(t *testing.T, network string, port int) (string, map[string]any) {
	t.Helper()
	i := vpnExample("openvpn-server")
	i.Options["transport"] = network
	i.Port = port
	m, err := New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(m.root, "data", i.Name)
	if err = os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	ca, err := loadVPNCA(dir, true)
	if err != nil {
		t.Fatal(err)
	}
	m.instances[i.Name] = i
	raw, err := m.HostVPNProfile(i.Name, "alice")
	if err != nil {
		t.Fatal(err)
	}
	cert, key, err := ca.issue(i.Options["host"], true)
	if err != nil {
		t.Fatal(err)
	}
	server := map[string]any{"type": "openvpn-server", "tag": "in", "listen": "127.0.0.1", "listen_port": port, "network": network, "address": []string{"10.8.0.1/24"}, "tls": map[string]any{"certificate": string(cert), "key": string(key), "client_certificate": string(vpnCertPEM(ca.cert.Raw)), "verify_client_certificate": "require"}}
	return strings.Replace(raw, "remote "+i.Options["host"], "remote 127.0.0.1", 1), server
}

func TestProviderImport(t *testing.T) {
	wg, _ := providerTestWG(t, 51820)
	dual := strings.Replace(wg, "MTU = 1320", "Address = 2001:db8::2/128", 1) + `AllowedIPs = ::/0
`
	if ep, err := providerEndpoint("wireguard", dual, ""); err != nil || len(ep["address"].([]string)) != 2 {
		t.Fatal("dual-stack", err)
	}
	if providerDNS(wg) != "172.16.0.1" {
		t.Fatal("missing first tunnel DNS")
	}
	ep, err := providerEndpoint("wireguard", wg, "")
	if err != nil || ep["peers"].([]any)[0].(map[string]any)["port"] != 51820 {
		t.Fatal(err)
	}
	ovpn, _ := providerTestOVPN(t, "udp", 11946)
	ep, err = providerEndpoint("openvpn", ovpn, "")
	if err != nil || ep["type"] != "openvpn-client" || ep["network"] != "udp4" || ep["tls"].(map[string]any)["server_name"] != "vpn.example.org" {
		t.Fatal("OpenVPN", err)
	}
	cred := fmt.Sprintf(`{"username":"fixture","password":%q}`, vpnTestSecret())
	auth := strings.Split(ovpn, "<cert>")[0] + "auth-user-pass\n"
	if ep, err = providerEndpoint("openvpn", auth, cred); err != nil || ep["username"] != "fixture" {
		t.Fatal("auth", err)
	}
	oc := `{"server":"https://vpn.example.org:443/team","flavor":"anyconnect","no_udp":true}`
	if ep, err = providerEndpoint("openconnect", oc, cred); err != nil || ep["tag"] != "vpn" {
		t.Fatal("OpenConnect", err)
	}
	if _, err := providerEndpoint("openvpn", auth+`sndbuf 0
rcvbuf 0
fast-io
`, cred); err != nil {
		t.Fatal(err)
	}
	for _, bad := range [][3]string{
		{"openvpn", ovpn + `script-security 2
up /etc/openvpn/update-resolv-conf
down /etc/openvpn/update-resolv-conf
`, ""},
		{"wireguard", wg + "[Peer]\n", ""}, {"wireguard", wg + "PostUp = secret", ""}, {"wireguard", strings.Replace(wg, "MTU = 1320", "SaveConfig = true", 1), ""},
		{"wireguard", strings.Replace(wg, "127.0.0.1:51820", "127.0.0.1:65536", 1), ""}, {"wireguard", strings.Replace(wg, "PrivateKey = ", "PrivateKey = secret", 1), ""},
		{"openvpn", ovpn + "up secret\n", ""}, {"openvpn", ovpn + "script-security 2\n", ""}, {"openvpn", auth, ""}, {"openvpn", ovpn + "ca /tmp/secret\n", ""}, {"openvpn", ovpn + "plugin secret\n", ""},
		{"openconnect", oc, ""}, {"openconnect", oc, cred + "{}"}, {"openconnect", `{"server":"http://vpn.test"}`, cred},
		{"openconnect", `{"server":"https://vpn.test","tls":{"insecure":true}}`, cred}, {"openconnect", `{"server":"https://vpn.test","csd":{"wrapper_path":"secret"}}`, cred},
		{"openconnect", `{"server":"https://vpn.test","system":true}`, cred}, {"openconnect", `{"server":"https://secret@vpn.test"}`, cred},
	} {
		if got, err := providerEndpoint(bad[0], bad[1], bad[2]); got != nil || err == nil || strings.Contains(err.Error(), "secret") {
			t.Errorf("unsafe %s import", bad[0])
		}
	}
}

func providerTestCore(t *testing.T, mode string, cfg map[string]any) {
	t.Helper()
	bin := os.Getenv("SING_BOX_BINARY")
	if bin == "" {
		t.Skip("requires official sing-box")
	}
	raw, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.CommandContext(t.Context(), bin, mode, "-D", t.TempDir(), "-c", "stdin")
	cmd.Stdin = strings.NewReader(string(raw))
	if mode == "check" {
		if err = cmd.Run(); err != nil {
			t.Fatal("sing-box check", err)
		}
		return
	}
	if err = cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cmd.Process.Kill(); cmd.Wait() })
}

func TestProviderImportTransfer(t *testing.T) {
	type obj = map[string]any
	for _, method := range []string{"wireguard", "udp", "tcp", "openconnect", "udp-service", "tcp-service", "udp-denied", "tcp-denied"} {
		t.Run(method, func(t *testing.T) {
			t.Parallel()
			if method == "openconnect" {
				ep, err := providerEndpoint(method, `{"server":"https://vpn.example.org","flavor":"anyconnect","no_udp":true}`, fmt.Sprintf(`{"username":"fixture","password":%q}`, vpnTestSecret()))
				if err != nil {
					t.Fatal(err)
				}
				providerTestCore(t, "check", obj{"endpoints": []any{ep}})
				return
			}
			port := gostTestPort(t)
			var raw, host, kind, extra string
			network, auth, _ := strings.Cut(method, "-")
			var server obj
			if method == "wireguard" {
				host, kind = "172.16.0.1", method
				raw, server = providerTestWG(t, port)
			} else {
				host, kind = "10.8.0.1", "openvpn"
				raw, server = providerTestOVPN(t, network, port)
				if auth != "" {
					password := vpnTestSecret()
					raw, _, _ = strings.Cut(raw, "<cert>")
					raw += "auth-user-pass\n"
					server["users"] = []map[string]string{{"username": "fixture", "password": password}}
					tls := server["tls"].(map[string]any)
					tls["verify_client_certificate"] = "none"
					delete(tls, "client_certificate")
					if auth == "denied" {
						password = vpnTestSecret()
					}
					extra = fmt.Sprintf(`{"username":"fixture","password":%q}`, password)
				}
			}

			providerTestCore(t, "run", obj{"endpoints": []any{server}, "outbounds": []any{obj{"type": "direct", "tag": "direct"}}, "route": obj{"final": "direct"}})
			site := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.Copy(w, r.Body) }))
			defer site.Close()
			listen := gostTestPort(t)
			data, _, err := providerConfig(Instance{Kind: VPN, Port: listen, Options: map[string]string{"method": kind, "provider": "custom", "profile": raw, "extra": extra}}, true)
			var cfg obj
			if err != nil || json.Unmarshal([]byte(data), &cfg) != nil {
				t.Fatal("failed to build profile", err)
			}
			proxy, _ := url.Parse(fmt.Sprintf("socks5://127.0.0.1:%d", listen))
			providerTestCore(t, "check", cfg)
			providerTestCore(t, "run", cfg)
			client := http.Client{Timeout: 2 * time.Second, Transport: &http.Transport{Proxy: http.ProxyURL(proxy), DisableKeepAlives: true}}
			expected := strings.Repeat("import-test", 4096)
			limit := 10 * time.Second
			if auth == "denied" {
				limit = 4 * time.Second
			}
			for until := time.Now().Add(limit); time.Now().Before(until); time.Sleep(100 * time.Millisecond) {
				res, err := client.Post(fmt.Sprintf("http://%s:%d", host, site.Listener.Addr().(*net.TCPAddr).Port), "application/octet-stream", strings.NewReader(expected))
				if err != nil {
					continue
				}
				if auth == "denied" {
					res.Body.Close()
					t.Fatal("invalid credentials reached origin")
				}
				got, _ := io.ReadAll(res.Body)
				res.Body.Close()
				if string(got) == expected {
					return
				}
			}
			if auth != "denied" {
				t.Fatal("no round trip via imported endpoint")
			}
		})
	}
}
