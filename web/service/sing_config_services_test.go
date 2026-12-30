package service

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/mhsanaei/3x-ui/v2/coremgr"
	"github.com/mhsanaei/3x-ui/v2/database"
	"github.com/mhsanaei/3x-ui/v2/database/model"
)

func TestSingConfigServices(t *testing.T) {
	type obj = map[string]any
	tls := singTestTLS(t)
	direct := obj{"override_address": "192.0.2.1", "override_port": 8080}
	t.Run("direct", func(t *testing.T) {
		in, c := singFixture(t, "direct", direct, nil)
		checkSingNative(t, in, c)
		in.Listen = "0.0.0.0"
		if _, err := SingConfig(in, c, "hidden"); err == nil {
			t.Fatal("public Direct")
		}
	})
	for _, typ := range []string{"acme", "cloudflare-origin-ca"} {
		t.Run(typ, func(t *testing.T) {
			provider := obj{"type": typ, "tag": "site", "domain": "example.org", "http_client": "web"}
			if typ == "cloudflare-origin-ca" {
				provider["api_token"] = uuid.NewString()
			}
			in, c := singFixture(t, "anytls", obj{"tls": obj{"enabled": true, "certificate_provider": "site"}}, obj{
				"certificate_providers": []any{provider},
				"http_clients":          []any{obj{"tag": "web", "version": 2}},
				"route":                 obj{"default_http_client": "web"},
			})
			if ports, err := SingExtraPorts(in.Settings); err != nil || typ == "acme" && ports != "80,443" || typ != "acme" && ports != "" {
				t.Fatal("challenge ports", ports, err)
			}
			checkSingNative(t, in, c)
			in.Settings = strings.Replace(in.Settings, `"http_client":"web"`, `"http_client":"removed"`, 1)
			if _, err := SingConfig(in, c, "hidden"); err == nil {
				t.Fatal("removed HTTP client")
			}
		})
	}
	t.Run("realm-service", func(t *testing.T) {
		in, c := singFixture(t, "direct", direct, obj{"services": []any{obj{"tag": "realm", "type": "hysteria-realm", "listen": "127.0.0.1", "listen_port": 19881, "tls": tls, "users": []any{obj{"name": "sample", "token": uuid.NewString()}}}}})
		checkSingNative(t, in, c)
	})
	t.Run("realm-client", func(t *testing.T) {
		realm := obj{"server_url": "https://192.0.2.1", "token": uuid.NewString(), "realm_id": "demo", "stun_servers": []string{"192.0.2.2:3478"}, "http_client": "web"}
		in, c := singFixture(t, "hysteria2", obj{"tls": tls, "realm": realm}, obj{"http_clients": []any{obj{"tag": "web", "version": 2}}})
		checkSingNative(t, in, c)
	})
	t.Run("resolved", func(t *testing.T) {
		if runtime.GOOS != "linux" {
			t.Skip("Linux only")
		}
		in, c := singFixture(t, "direct", direct, obj{"services": []any{obj{"tag": "local", "type": "resolved", "listen": "127.0.0.53", "listen_port": 19883}}, "dns": obj{"servers": []any{obj{"type": "resolved", "tag": "resolver", "service": "local"}}}})
		checkSingNative(t, in, c)
	})
}
func TestSingConfigSpecialGuards(t *testing.T) {
	t.Setenv("XUI_SING_BOX_ISOLATED_NETWORK", "")
	for _, body := range []string{
		`{"outbounds":[{"type":"bridge","tag":"b","acknowledge_network_changes":true}]}`,
		`{"outbounds":[{"type":"tor","instance":"t","tag":"external","extra_args":["x"]}]}`,
		`{"outbounds":[{"type":"direct","tag":"a"},{"type":"direct","tag":"b"},{"type":"selector","tag":"s","outbounds":["a"],"default":"b"}]}`,
		`{"certificate_providers":[{"type":"acme","tag":"a","domain":"example.org","data_directory":"/tmp"}]}`,
		`{"certificate_providers":[{"type":"acme","tag":"a","alternative_http_port":19763}]}`,
		`{"dns":{"servers":[{"type":"resolved","tag":"dns","service":"removed"}]}}`,
		`{"services":[{"type":"resolved","tag":"r","listen":"0.0.0.0","listen_port":19882}]}`,
		`{"services":[{"type":"ssm-api","tag":"s","listen":"127.0.0.1","listen_port":19888}]}`,
		`{"http_clients":[{"tag":"h","detour":"r"}],"outbounds":[{"type":"hysteria2","tag":"r","realm":{"server_url":"https://example.org","realm_id":"x","stun_servers":["192.0.2.1"],"http_client":"h"}}]}`,
		`{"http_clients":[{"tag":"h","domain_resolver":{"server":"missing"}}]}`,
		`{"outbounds":[{"type":"hysteria2","tag":"r","realm":{"server_url":"https://example.org","realm_id":"x","stun_servers":["192.0.2.1"],"port_mapping":{"enabled":true}}}]}`,
	} {
		var extra map[string]any
		if err := json.Unmarshal([]byte(body), &extra); err != nil {
			t.Fatal(err)
		}
		in, c := singFixture(t, "redirect", map[string]any{}, extra)
		if _, err := SingConfig(in, c, "hidden"); err == nil {
			t.Fatal("accepted", body)
		}
	}
	if err := ValidateSingOutbounds([]any{map[string]any{"type": "tor", "tag": "t", "instance": "test"}}); err == nil {
		t.Fatal("imported Tor")
	}
}
func TestSingTorDependency(t *testing.T) {
	trustServiceDB(t)
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "instances.json"), []byte(`[{"Name":"sample","Kind":"tor","Version":"system","Port":1081}]`), 0600); err != nil {
		t.Fatal(err)
	}
	m, err := coremgr.New(root)
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	prior := activeCores.Swap(&coreRuntime{manager: m})
	defer activeCores.Store(prior)
	in, c := singFixture(t, "mixed", map[string]any{}, map[string]any{"outbounds": []any{map[string]any{"type": "tor", "instance": "sample", "tag": "t"}}})
	in.Protocol = model.SingBox
	if _, err := SingConfig(in, c, "hidden"); err == nil {
		t.Fatal("stopped Tor resolved")
	}
	if err := database.GetDB().Create(in).Error; err != nil {
		t.Fatal(err)
	}
	cmd := CoreCommand{Action: "delete", Instance: coremgr.Instance{Name: "sample"}, Confirm: true}
	if _, err := cmd.Run(t.Context()); err == nil || !strings.Contains(err.Error(), "Tor reference") {
		t.Fatal("dependency guard", err)
	}
}

func TestSingConfigBridgeIsolated(t *testing.T) {
	if os.Getenv("XUI_SING_BOX_ISOLATED_NETWORK") != "1" {
		t.Skip("requires a read-only host netns handle in a separate Linux network namespace")
	}
	in, c := singFixture(t, "redirect", map[string]any{}, map[string]any{"outbounds": []any{map[string]any{"type": "bridge", "tag": "b", "acknowledge_network_changes": true}}})
	checkSingNative(t, in, c)
}

func TestSingConfigDirectRealmLive(t *testing.T) {
	bin := os.Getenv("SING_BOX_BINARY")
	if bin == "" {
		t.Skip("requires official binary")
	}
	type obj = map[string]any
	cert := singTestTLS(t)
	token := uuid.NewString()
	in, c := singFixture(t, "direct", obj{"network": "tcp", "override_address": "127.0.0.1", "override_port": 19881}, obj{"services": []any{obj{"tag": "realm", "type": "hysteria-realm", "listen": "127.0.0.1", "listen_port": 19881, "tls": cert, "users": []any{obj{"name": "demo", "token": token, "max_realms": 1}}}}})
	body, err := SingConfig(in, c, uuid.NewString())
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.CommandContext(t.Context(), bin, "run", "-D", t.TempDir(), "-c", "stdin")
	cmd.Stdin = strings.NewReader(body)
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { cmd.Process.Kill(); cmd.Wait() }()
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM([]byte(cert["certificate"].(string)))
	client := http.Client{Timeout: time.Second * 2, Transport: &http.Transport{ForceAttemptHTTP2: true, TLSClientConfig: &tls.Config{RootCAs: pool, ServerName: "example.org"}}}
	defer client.CloseIdleConnections()
	for _, tc := range []struct {
		id, key string
		status  int
	}{{"one", "invalid", 401}, {"one", token, 200}, {"two", token, 429}} {
		deadline := time.Now().Add(4 * time.Second)
		for {
			req, err := http.NewRequest("POST", "https://127.0.0.1:19880/v1/"+tc.id+"/", strings.NewReader(`{"addresses":["192.0.2.1:443"]}`))
			if err != nil {
				t.Fatal(err)
			}
			req.Header.Set("Authorization", "Bearer "+tc.key)
			res, err := client.Do(req)
			if err != nil {
				if time.Now().After(deadline) {
					t.Fatal(err)
				}
				time.Sleep(time.Millisecond * 50)
				continue
			}
			res.Body.Close()
			if res.StatusCode != tc.status || res.ProtoMajor != 2 {
				t.Fatalf("expected HTTP/2 %d, received %s %d", tc.status, res.Proto, res.StatusCode)
			}
			break
		}
	}
}

func TestSingTorOffline(t *testing.T) {
	if os.Getenv("XUI_TOR_OFFLINE_TEST") != "1" {
		t.Skip("requires isolated offline Tor package")
	}
	if _, err := os.Stat("/.dockerenv"); err != nil {
		t.Fatal("requires offline container")
	}
	m, err := coremgr.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	prior := activeCores.Swap(&coreRuntime{manager: m})
	defer activeCores.Store(prior)
	i := coremgr.Instance{Name: "offline", Kind: "tor", Version: "system"}
	if _, err = m.ConfirmedAction("create", i, true); err != nil {
		t.Fatal(err)
	}
	i = m.Snapshot().Instances[0].Instance
	if _, err = m.ConfirmedAction("start", i, true); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for {
		m.Tick()
		if port, ready := m.SingTorPort(i.Name); ready && port == i.Port {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("offline Tor SOCKS timeout")
		}
		time.Sleep(100 * time.Millisecond)
	}
	in, c := singFixture(t, "mixed", map[string]any{}, map[string]any{"outbounds": []any{map[string]any{"type": "tor", "instance": i.Name, "tag": "t"}}})
	checkSingNative(t, in, c)
	if _, err = m.Action("stop", i); err != nil {
		t.Fatal(err)
	}
	if _, err = SingConfig(in, c, "hidden"); err == nil {
		t.Fatal("Tor dependency must fail closed")
	}
}
