package service

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mhsanaei/3x-ui/v2/database"
	"github.com/mhsanaei/3x-ui/v2/database/model"
	"github.com/mhsanaei/3x-ui/v2/localops"
	"github.com/mhsanaei/3x-ui/v2/web/entity"
)

func writeTestPair(t *testing.T, dir, domain string) (string, string, string, string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(1), DNSNames: []string{domain}, IPAddresses: []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("::1")}, NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	certPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	keyPEM := string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}))

	certFile, keyFile := filepath.Join(dir, "c.pem"), filepath.Join(dir, "k.pem")
	if os.WriteFile(certFile, []byte(certPEM), 0o600) != nil || os.WriteFile(keyFile, []byte(keyPEM), 0o600) != nil {
		t.Fatal("write")
	}
	return certFile, keyFile, certPEM, keyPEM
}

// what the form stores for a good certificate, by file and pasted in, must pass
func TestCheckCertificatesAccepts(t *testing.T) {
	certFile, keyFile, certPEM, keyPEM := writeTestPair(t, t.TempDir(), "example.org")
	for name, certificate := range map[string]streamCertificate{
		"files":  {CertificateFile: certFile, KeyFile: keyFile},
		"pasted": {Certificate: strings.Split(certPEM, "\n"), Key: strings.Split(keyPEM, "\n"), Usage: "encipherment"},
	} {
		stream, _ := json.Marshal(map[string]any{"security": "tls", "tlsSettings": map[string]any{"certificates": []any{certificate}}})
		if err := checkCertificates("", string(stream)); err != nil {
			t.Error(name, err)
		}
	}
}

func TestCheckCertificates(t *testing.T) {
	missing := `{"security":"tls","tlsSettings":{"certificates":[{"certificateFile":"/nonexistent.crt","keyFile":"/nonexistent.key"}]}}`
	if checkCertificates("", missing) == nil {
		t.Error("missing files accepted")
	}
	if checkCertificates("", `{"security":"tls","tlsSettings":{"certificates":[{"certificateFile":"","keyFile":""}]}}`) == nil {
		t.Error("empty certificate accepted")
	}
	for name, stream := range map[string]string{
		"unchanged": missing,
		"reality":   `{"security":"reality"}`,
		"no list":   `{"security":"tls","tlsSettings":{}}`,
		"authority": `{"security":"tls","tlsSettings":{"certificates":[{"usage":"verify","certificate":["x"]}]}}`,
	} {
		old := ""
		if name == "unchanged" {
			old = missing
		}
		if err := checkCertificates(old, stream); err != nil {
			t.Error(name, err)
		}
	}
}

func TestSharedCertificateDependencies(t *testing.T) {
	trustServiceDB(t)
	s := SettingService{}
	if s.SetCertFile("/etc/site.crt") != nil || s.SetKeyFile("/etc/site.key") != nil {
		t.Fatal("configure")
	}
	in, u := singFixture(t, "anytls", map[string]any{"tls": map[string]any{"enabled": true, "certificate_path": "/etc/site.crt", "key_path": "/etc/site.key"}}, nil)
	in.Protocol = model.SingBox
	in.UserId = 9
	if len(u) != 1 || database.GetDB().Create(in).Error != nil {
		t.Fatal("fixture")
	}
	pairs, e := s.SharedCertificates(9)
	if e != nil || len(pairs) != 1 || len(pairs[0].Dependents) != 1 || pairs[0].Dependents[0] != in.Id {
		t.Fatal("dependency", e)
	}
	pairs, e = s.SharedCertificates(8)
	if e != nil || len(pairs[0].Dependents) != 0 {
		t.Fatal("scope")
	}
	if e := s.checkSharedCertificates(&entity.AllSetting{}); e != nil {
		t.Fatal("dependent inbound blocked turning panel TLS off", e)
	}
	if s.checkSharedCertificates(&entity.AllSetting{WebCertFile: "/etc/site.crt", WebKeyFile: "/etc/site.key"}) != nil {
		t.Fatal("blocked renewal")
	}
}

func TestLocalDomainsAndSAN(t *testing.T) {
	trustServiceDB(t)
	dir := t.TempDir()
	t.Setenv("XUI_DB_FOLDER", dir)
	cert, key, _, _ := writeTestPair(t, dir, "panel.example.org")
	s := SettingService{}
	for k, v := range map[string]string{"webDomain": "panel.example.org", "webCertFile": cert, "webKeyFile": key, "subURI": "https://sub.example.org/secret-path/?secret=hidden"} {
		if err := s.saveSetting(k, v); err != nil {
			t.Fatal(err)
		}
	}
	stream := func(name string) string {
		return fmt.Sprintf(`{"security":"tls","network":"ws","tlsSettings":{"serverName":%q,"certificates":[{"certificateFile":%q,"keyFile":%q}]},"externalProxy":[{"dest":"backup.example.org"}]}`, name, cert, key)
	}
	original := stream("panel.example.org")
	for _, name := range []string{"panel.example.org", "127.0.0.1", "[::1]", "bad.example.org", "127.0.0.2"} {
		want := name != "bad.example.org" && name != "127.0.0.2"
		if e := checkCertificates(original, stream(name)); (e == nil) != want {
			t.Fatalf("Xray SAN %q: %v", name, e)
		}
		if e := checkSingCertificate(map[string]any{"enabled": true, "server_name": name, "certificate_path": cert, "key_path": key}); (e == nil) != want {
			t.Fatalf("sing-box SAN %q: %v", name, e)
		}
	}
	if s.checkSharedCertificates(&entity.AllSetting{WebDomain: "other.example.org", WebCertFile: cert, WebKeyFile: key}) == nil {
		t.Fatal("mismatched panel SAN")
	}
	in := model.Inbound{UserId: 2, Protocol: model.VLESS, Tag: "own", Port: 9000, StreamSettings: original, Enable: true}
	if e := database.GetDB().Create(&in).Error; e != nil {
		t.Fatal(e)
	}
	nextCert, nextKey, _, _ := writeTestPair(t, t.TempDir(), "next.example.org")
	if e := s.checkSharedCertificates(&entity.AllSetting{WebDomain: "next.example.org", WebCertFile: nextCert, WebKeyFile: nextKey}); e != nil {
		t.Fatal("dependent inbound blocked a new panel certificate", e)
	}
	rows, e := LocalDomains(t.Context(), 2, "")
	if e != nil || len(rows) != 3 || rows[1].Domain != "panel.example.org" || len(rows[1].InboundIDs) != 1 || rows[1].InboundIDs[0] != in.Id || len(rows[1].Certificates) != 1 || rows[1].Certificates[0].Problem != "" {
		t.Fatalf("inventory %+v %v", rows, e)
	}
	data, _ := json.Marshal(rows)
	if strings.Contains(string(data), "secret") || strings.Contains(string(data), dir) || !strings.Contains(string(data), "vless/ws") {
		t.Fatal(string(data))
	}
	if _, e = LocalDomains(t.Context(), 1, "backup.example.org"); e == nil {
		t.Fatal("other owner DNS")
	}
	if _, e = LocalDomains(t.Context(), 2, "not-saved.example.org"); e == nil {
		t.Fatal("unconfigured DNS")
	}
	if e = s.saveSetting("webDomain", "127.0.0.1"); e != nil {
		t.Fatal(e)
	}
	row, e := LocalDomains(t.Context(), 2, "127.0.0.1")
	if e != nil || len(row) != 1 || len(row[0].DNS) != 1 || row[0].DNS[0] != "127.0.0.1" {
		t.Fatal(e)
	}
}

func TestLocalTLSLiveApplyRollback(t *testing.T) {
	trustServiceDB(t)
	dir := t.TempDir()
	const domain = "panel.example.org"
	cert, key, _, _ := writeTestPair(t, dir, domain)
	s := SettingService{}
	for k, v := range map[string]string{"webDomain": domain, "webCertFile": cert, "webKeyFile": key} {
		if err := s.saveSetting(k, v); err != nil {
			t.Fatal(err)
		}
	}
	pair, err := tls.LoadX509KeyPair(cert, key)
	if err != nil {
		t.Fatal(err)
	}
	cfg, stop := RegisterTLS("Panel", cert, key, domain, pair)
	defer stop()
	served := func(want tls.Certificate) {
		t.Helper()
		leaf, e := x509.ParseCertificate(want.Certificate[0])
		if e != nil {
			t.Fatal(e)
		}
		roots := x509.NewCertPool()
		roots.AddCert(leaf)
		srv, cli := net.Pipe()
		defer srv.Close()
		defer cli.Close()
		srv.SetDeadline(time.Now().Add(4 * time.Second))
		cli.SetDeadline(time.Now().Add(4 * time.Second))
		done := make(chan error, 1)
		go func() { done <- tls.Server(srv, cfg).Handshake() }()
		client := tls.Client(cli, &tls.Config{ServerName: domain, RootCAs: roots})
		if e = client.Handshake(); e != nil {
			t.Fatal(e)
		}
		if e = <-done; e != nil || !client.ConnectionState().PeerCertificates[0].Equal(leaf) {
			t.Fatal("served wrong certificate", e)
		}
	}
	served(pair)
	cmd := localops.Command{Target: "Panel", Action: "tls-preview"}
	writeTestPair(t, dir, "wrong.example.org")
	if _, e := LocalTLSAction(cmd, 1); e == nil {
		t.Fatal("accepted wrong SAN")
	}
	served(pair)
	writeTestPair(t, dir, domain)
	preview, e := LocalTLSAction(cmd, 1)
	if e != nil {
		t.Fatal(e)
	}
	apply := localops.Command{Target: "Panel", Action: "tls-apply", Token: preview.Token}
	if _, e = LocalTLSAction(apply, 1); e == nil {
		t.Fatal("unconfirmed apply")
	}
	apply.Confirm = true
	writeTestPair(t, dir, domain)
	if _, e = LocalTLSAction(apply, 1); e == nil {
		t.Fatal("stale preview")
	}
	served(pair)
	next, e := tls.LoadX509KeyPair(cert, key)
	if e != nil {
		t.Fatal(e)
	}
	preview, e = LocalTLSAction(cmd, 1)
	if e != nil {
		t.Fatal(e)
	}
	apply.Token = preview.Token
	if _, e = LocalTLSAction(apply, 1); e != nil {
		t.Fatal(e)
	}
	served(next)
	cmd.Action = "tls-rollback-preview"
	preview, e = LocalTLSAction(cmd, 1)
	if e != nil {
		t.Fatal(e)
	}
	apply.Action = "tls-rollback"
	apply.Token = preview.Token
	if _, e = LocalTLSAction(apply, 1); e != nil {
		t.Fatal(e)
	}
	served(pair)
	if _, e = LocalTLSAction(apply, 1); e == nil {
		t.Fatal("replayed rollback")
	}
}
