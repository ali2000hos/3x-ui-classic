package service

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Only in a loopback-only test namespace. Pebble validates a real HTTP-01 challenge.
// The Origin CA fixture signs the actual CSR locally and never uses an account.
func TestSingIssuance(t *testing.T) {
	if os.Getenv("XUI_LOCAL_CA_TEST") != "1" {
		t.Skip("requires isolated test CA")
	}
	interfaces, err := net.Interfaces()
	if err != nil {
		t.Fatal(err)
	}
	for _, i := range interfaces {
		if i.Flags&net.FlagUp != 0 && i.Flags&net.FlagLoopback == 0 {
			t.Fatal("requires loopback only")
		}
	}
	const domain = "panel.example.org"
	for _, kind := range []string{"acme", "cloudflare-origin-ca"} {
		t.Run(kind, func(t *testing.T) {
			type obj = map[string]any
			dir := t.TempDir()
			roots := x509.NewCertPool()
			issuer := obj{"type": kind, "tag": "site", "domain": domain, "http_client": "web"}
			trust := "/fixture/ca.pem"
			if kind == "acme" {
				issuer["provider"] = "https://localhost:14000/dir"
				issuer["email"] = "operator@example.org"
				issuer["alternative_http_port"] = 5002
				issuer["disable_tls_alpn_challenge"] = true
				rootPEM, e := os.ReadFile("/fixture/root.pem")
				if e != nil || !roots.AppendCertsFromPEM(rootPEM) {
					t.Fatal("Pebble root unavailable")
				}
			} else {
				key, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
				if e != nil {
					t.Fatal(e)
				}
				ca := &x509.Certificate{SerialNumber: big.NewInt(1), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().AddDate(1, 0, 0), DNSNames: []string{"api.cloudflare.com"}}
				der, e := x509.CreateCertificate(rand.Reader, ca, ca, key.Public(), key)
				if e != nil {
					t.Fatal(e)
				}
				root, e := x509.ParseCertificate(der)
				if e != nil {
					t.Fatal(e)
				}
				roots.AddCert(root)
				trust = filepath.Join(dir, "fixture.pem")
				if e = os.WriteFile(trust, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0600); e != nil {
					t.Fatal(e)
				}
				token := rand.Text()
				issuer["api_token"] = token
				issuer["request_type"] = "origin-ecc"
				issuer["requested_validity"] = 90
				handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					var req struct {
						CSR       string
						Hostnames []string
					}
					if r.Method != "POST" || r.URL.Path != "/client/v4/certificates" || r.Header.Get("Authorization") != "Bearer "+token || json.NewDecoder(r.Body).Decode(&req) != nil || len(req.Hostnames) != 1 || req.Hostnames[0] != domain {
						http.Error(w, "invalid request", 400)
						return
					}
					b, _ := pem.Decode([]byte(req.CSR))
					if b == nil {
						w.WriteHeader(400)
						return
					}
					csr, e := x509.ParseCertificateRequest(b.Bytes)
					if e != nil || csr.CheckSignature() != nil {
						w.WriteHeader(400)
						return
					}
					leaf := &x509.Certificate{SerialNumber: big.NewInt(2), DNSNames: []string{domain}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().AddDate(0, 0, 90)}
					data, e := x509.CreateCertificate(rand.Reader, leaf, root, csr.PublicKey, key)
					if e != nil {
						w.WriteHeader(500)
						return
					}
					json.NewEncoder(w).Encode(obj{"success": true, "result": obj{"certificate": string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: data}))}})
				})
				server := &http.Server{Handler: handler, TLSConfig: &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}}}
				l, e := net.Listen("tcp", "127.0.0.1:443")
				if e != nil {
					t.Fatal(e)
				}
				defer server.Close()
				go server.ServeTLS(l, "", "")
			}
			in, users := singFixture(t, "anytls", obj{"tls": obj{"enabled": true, "certificate_provider": "site"}}, obj{"certificate_providers": []any{issuer}, "http_clients": []any{obj{"tag": "web", "engine": "go"}}})
			raw, e := SingConfig(in, users, rand.Text())
			if e != nil {
				t.Fatal(e)
			}
			cmd := exec.Command(os.Getenv("SING_BOX_BINARY"), "run", "-c", "/dev/stdin")
			cmd.Env = append(os.Environ(), "SSL_CERT_FILE="+trust)
			cmd.Dir = dir
			cmd.Stdin = strings.NewReader(raw)
			if e = cmd.Start(); e != nil {
				t.Fatal(e)
			}
			defer func() { cmd.Process.Kill(); cmd.Wait() }()
			deadline := time.Now().Add(45 * time.Second)
			for {
				c, e := tls.DialWithDialer(&net.Dialer{Timeout: 2 * time.Second}, "tcp", "127.0.0.1:19880", &tls.Config{RootCAs: roots, ServerName: domain})
				if e == nil {
					c.Close()
					return
				}
				if time.Now().After(deadline) {
					t.Fatal(e)
				}
				time.Sleep(300 * time.Millisecond)
			}
		})
	}
}
