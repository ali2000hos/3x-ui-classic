package service

import (
	"crypto/sha256"
	"encoding/hex"
	"net"
	"net/http/httptest"
	"testing"
)

func TestCertPinIsTheLeafHash(t *testing.T) {
	server := httptest.NewTLSServer(nil)
	defer server.Close()
	host, port, err := net.SplitHostPort(server.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(server.Certificate().Raw)
	got, err := CertPin(host, port, "example.com")
	if err != nil || got != hex.EncodeToString(sum[:]) {
		t.Fatalf("%s %v", got, err)
	}
}
