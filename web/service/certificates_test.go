package service

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// what the form stores for a good certificate, by file and pasted in, must pass
func TestCheckCertificatesAccepts(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(1), NotAfter: time.Now().Add(time.Hour)}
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
	dir := t.TempDir()
	certFile, keyFile := filepath.Join(dir, "c.pem"), filepath.Join(dir, "k.pem")
	if os.WriteFile(certFile, []byte(certPEM), 0o600) != nil || os.WriteFile(keyFile, []byte(keyPEM), 0o600) != nil {
		t.Fatal("write")
	}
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
