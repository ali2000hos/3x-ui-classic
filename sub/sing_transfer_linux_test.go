package sub

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	stdtls "crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"maps"
	"math/big"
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

	"github.com/mhsanaei/3x-ui/v2/database"
	"github.com/mhsanaei/3x-ui/v2/database/model"
	"github.com/mhsanaei/3x-ui/v2/web/service"
)

// Transfer through an actual generated subscription and the matching managed server.
// The only client override is a local trust anchor for the temporary certificate.
func TestSingGeneratedTransfer(t *testing.T) {
	bin := os.Getenv("SING_BOX_BINARY")
	if bin == "" {
		t.Skip("requires sing-box binary")
	}
	testDB(t)
	payload := bytes.Repeat([]byte("transfer"), 1024)
	chunked := bytes.Repeat(payload, 32)
	dst := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/chunked" {
			w.(http.Flusher).Flush()
			w.Write(chunked)
			return
		}
		w.Header().Set("Content-Length", fmt.Sprint(len(payload)))
		w.Write(payload)
	}))
	defer dst.Close()
	// Cronet rejects the unusually long lifetime of httptest's default certificate.
	secret, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	leaf := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), DNSNames: []string{"example.com"}, IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)}}
	der, err := x509.CreateCertificate(rand.Reader, leaf, leaf, &secret.PublicKey, secret)
	if err != nil {
		t.Fatal(err)
	}
	fixture := httptest.NewUnstartedServer(nil)
	fixture.TLS = &stdtls.Config{Certificates: []stdtls.Certificate{{Certificate: [][]byte{der}, PrivateKey: secret}}}
	fixture.StartTLS()
	defer fixture.Close()
	key, err := x509.MarshalPKCS8PrivateKey(secret)
	if err != nil {
		t.Fatal(err)
	}
	cert := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	tls := map[string]any{"enabled": true, "server_name": "example.com", "certificate": cert, "key": string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: key}))}
	handshake := map[string]any{"server": "127.0.0.1", "server_port": fixture.Listener.Addr().(*net.TCPAddr).Port}
	realityKey, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	private := base64.RawURLEncoding.EncodeToString(realityKey.Bytes())
	reality := map[string]any{"enabled": true, "server_name": "example.com", "reality": map[string]any{"enabled": true, "handshake": handshake, "private_key": private, "short_id": []string{"abcd"}}}
	for name, listener := range map[string]map[string]any{
		"naive":     {"type": "naive", "tls": tls, "network": "tcp"},
		"shadowtls": {"type": "shadowtls", "handshake": handshake, "version": 3},
		"reality":   {"type": "vless", "tls": reality},
		"ech":       {"type": "vless", "tls": maps.Clone(tls)},
		"mixed":     {"type": "mixed"}, "socks": {"type": "socks"}, "http": {"type": "http", "tls": tls},
		"snell5":      {"type": "snell", "version": 5, "psk": "fixture-only-example"},
		"snell6":      {"type": "snell", "version": 6, "psk": "fixture-only-example"},
		"plain":       {"type": "hysteria", "up_mbps": 10, "down_mbps": 20, "tls": tls},
		"hysteria":    {"type": "hysteria", "up_mbps": 10, "down_mbps": 20, "tls": tls, "obfs": "fixture"},
		"hysteria2":   {"type": "hysteria2", "tls": tls, "obfs": map[string]any{"type": "salamander", "password": "fixture"}},
		"gecko":       {"type": "hysteria2", "tls": tls, "obfs": map[string]any{"type": "gecko", "password": "fixture"}},
		"vless":       {"type": "vless", "tls": tls},
		"trojan":      {"type": "trojan", "tls": tls},
		"shadowsocks": {"type": "shadowsocks", "method": "aes-128-gcm"},
		"anytls":      {"type": "anytls", "tls": tls},
		"tuic":        {"type": "tuic", "tls": tls},
	} {
		t.Run(name, func(t *testing.T) {
			var handles []net.Listener
			port := func() int {
				l, err := net.Listen("tcp", "127.0.0.1:0")
				if err != nil {
					t.Fatal(err)
				}
				handles = append(handles, l)
				return l.Addr().(*net.TCPAddr).Port
			}
			serverPort, apiPort, clientPort := port(), port(), port()
			cfg := map[string]any{"inbounds": []any{listener},
				"outbounds": []any{map[string]any{"type": "direct", "tag": "direct"}},
				"route":     map[string]any{"rules": []any{map[string]any{"ip_is_private": true, "outbound": "direct"}}}} // the target is on loopback
			var inner string
			var innerPort int
			if name == "ech" {
				raw, e := exec.Command(bin, "generate", "ech-keypair", "public.example.com").Output()
				if e != nil {
					t.Fatal(e)
				}
				_, key := pem.Decode(raw)
				listener["tls"].(map[string]any)["ech"] = map[string]any{"enabled": true, "key": string(key)}
			}
			if name == "shadowtls" {
				innerPort = port()
				cfg["route"] = map[string]any{"rules": []any{map[string]any{"inbound": "vless", "action": "route", "outbound": "dst", "override_address": "127.0.0.1", "override_port": innerPort}}}
				cfg["outbounds"] = []any{map[string]any{"type": "direct", "tag": "dst"}}
				inner = fmt.Sprintf(`{"inbounds":[{"type":"vmess","listen":"127.0.0.1","listen_port":%d,"users":[{"uuid":%q}]}]}`, innerPort, testUUID)
				// Keep the advertised VMess port unreachable. Only the server-side route reaches innerPort.
			}
			for _, l := range handles {
				l.Close()
			}
			clients := []model.Client{{ID: testUUID, Email: "b", Enable: true, Password: "example-fixture-pass", SubID: "s"}}
			settings, _ := json.Marshal(map[string]any{"clients": clients, "apiPort": apiPort, "config": cfg})
			in := model.Inbound{Protocol: model.SingBox, Tag: "vless", Listen: "127.0.0.1", Port: serverPort, Settings: string(settings)}
			if err := database.GetDB().Model(&model.Inbound{}).Where("tag=?", "vless").Updates(in).Error; err != nil {
				t.Fatal(err)
			}
			server, err := service.SingConfig(&in, clients, "test-secret")
			if err != nil {
				t.Fatal(err)
			}
			p := parseProfiles(fmt.Sprintf(`[{"name":"only","inbounds":["vless"],"template":{"mixedPort":%d}}]`, clientPort))[0]
			if name == "shadowtls" {
				p.Chain = "vless"
				p.Inbounds = append(p.Inbounds, "vmess")
			}
			body, _, err := NewSubClashService(NewSubService(false, "-ieo")).GetSingBox("s", "127.0.0.1", &p)
			if err != nil || strings.Contains(body, "PRIVATE KEY") || strings.Contains(body, "ECH KEYS") || strings.Contains(body, private) {
				t.Fatal("subscription", err)
			}
			switch name {
			case "naive", "ech", "reality", "vless", "trojan", "socks", "mixed", "anytls", "hysteria2", "tuic", "shadowsocks", "hysteria", "plain":
				draft, e := importSingOutbounds(body)
				if e != nil {
					t.Fatal("generated subscription import", e)
				}
				links, e := exportSingLinks(draft)
				if e != nil {
					t.Fatal("reverse conversion", e)
				}
				if _, e = importSingOutbounds(links); e != nil {
					t.Fatal("link reimport", e)
				}
			default:
				draft, e := importSingOutbounds(body)
				if e == nil {
					_, e = exportSingLinks(draft)
				}
				if e == nil || !strings.Contains(e.Error(), "proxy ") {
					t.Fatal("unsupported conversion needs a specific reason", e)
				}
			}
			var config map[string]any
			if err := json.Unmarshal([]byte(body), &config); err != nil {
				t.Fatal(err)
			}
			for _, item := range config["outbounds"].([]any) {
				if v, ok := item.(map[string]any)["tls"].(map[string]any); ok && name != "reality" {
					v["certificate"] = cert
					if name == "ech" && v["ech"] == nil {
						t.Fatal("missing ECH")
					}
				}
			}
			raw, _ := json.Marshal(config)
			start := func(data string, ready int) {
				cmd := exec.Command(bin, "run", "-c", "/dev/stdin")
				cmd.Env = append(os.Environ(), "LD_LIBRARY_PATH="+filepath.Dir(bin))
				cmd.Stdin = strings.NewReader(data)
				var logs bytes.Buffer
				cmd.Stderr = &logs
				cmd.Stdout = &logs
				if err := cmd.Start(); err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() {
					cmd.Process.Kill()
					cmd.Wait()
					if t.Failed() {
						t.Log(logs.String())
					}
				})
				for limit := time.Now().Add(4 * time.Second); time.Now().Before(limit); {
					c, e := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", ready), 100*time.Millisecond)
					if e == nil {
						c.Close()
						return
					}
					time.Sleep(40 * time.Millisecond)
				}
				t.Fatal("listener unavailable")
			}
			if inner != "" {
				if !strings.Contains(body, `"detour"`) {
					t.Fatal("missing ShadowTLS hop")
				}
				start(inner, innerPort)
			}
			start(server, apiPort)
			start(string(raw), clientPort)
			u, _ := url.Parse(fmt.Sprintf("socks5://127.0.0.1:%d", clientPort))
			client := http.Client{Timeout: 16 * time.Second, Transport: &http.Transport{Proxy: http.ProxyURL(u)}}
			defer client.CloseIdleConnections()
			url, want := dst.URL, payload
			if name == "hysteria" {
				url += "/chunked"
				want = chunked
			}
			response, err := client.Get(url)
			if err != nil {
				t.Fatal(err)
			}
			defer response.Body.Close()
			actual, err := io.ReadAll(response.Body)
			if err != nil || !bytes.Equal(actual, want) {
				t.Fatal("transfer mismatch", len(actual), err)
			}
		})
	}
}
