package service

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/pem"
	"github.com/mhsanaei/3x-ui/v2/database"
	"os"
	"path/filepath"
	"testing"
)

func TestCertHash(t *testing.T) {
	der := []byte("not really DER")
	text := string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: []byte("k")})) +
		string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	sum := sha256.Sum256(der)
	file := filepath.Join(t.TempDir(), "c.pem")
	if err := os.WriteFile(file, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][2]string{{file, ""}, {"", text}} {
		if got, err := CertHash(args[0], args[1]); err != nil || got != hex.EncodeToString(sum[:]) {
			t.Fatal(got, err)
		}
	}
	if _, err := CertHash("", "nothing"); err == nil {
		t.Fatal("text without a certificate was accepted")
	}
}

func TestConfiguredCertificatePin(t *testing.T) {
	if err := database.InitDB(filepath.Join(t.TempDir(), "pins.db")); err != nil {
		t.Fatal(err)
	}
	defer database.CloseDB()
	file := filepath.Join(t.TempDir(), "cert.pem")
	if err := os.WriteFile(file, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: []byte("der")}), 0600); err != nil {
		t.Fatal(err)
	}
	s := &SettingService{}
	if _, err := s.ConfiguredCertHash(file, ""); err == nil {
		t.Fatal("accepted unconfigured file")
	}
	if err := s.saveSetting("webCertFile", file); err != nil {
		t.Fatal(err)
	}
	if _, err := s.ConfiguredCertHash(file, ""); err != nil {
		t.Fatal(err)
	}
}
