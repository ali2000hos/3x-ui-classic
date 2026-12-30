package service

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestScanReality(t *testing.T) {
	server := httptest.NewUnstartedServer(http.NotFoundHandler())
	server.EnableHTTP2 = true
	server.StartTLS()
	defer server.Close()
	address := server.Listener.Addr().String()

	// a local address is never connected to
	results, err := ScanReality(context.Background(), address)
	if err != nil || len(results) != 1 || results[0].Feasible || results[0].LatencyMs != 0 {
		t.Fatal(results, err)
	}

	scanBlocked = func(net.IP) bool { return false }
	defer func() { scanBlocked, scanRoots = isBlockedIP, nil }()
	results, _ = ScanReality(context.Background(), address)
	if results[0].Feasible || results[0].Reason == "" { // self-signed
		t.Fatal(results[0])
	}
	scanRoots = x509.NewCertPool()
	scanRoots.AddCert(server.Certificate())
	results, _ = ScanReality(context.Background(), address)
	if !results[0].Feasible || len(results[0].ServerNames) != 1 || results[0].CertChainBytes != len(server.Certificate().Raw) {
		t.Fatal(results[0])
	}

	server.TLS.CurvePreferences = []tls.CurveID{tls.CurveP256} // needs a second hello
	if results, _ = ScanReality(context.Background(), address); results[0].Feasible || !strings.Contains(results[0].Reason, "HelloRetryRequest") {
		t.Fatal(results[0])
	}

	if tasks, err := realityScanTasks("192.0.2.0/30, example.com:8443"); err != nil || len(tasks) != 5 || tasks[4].port != "8443" {
		t.Fatal(tasks, err)
	}
	if _, err := realityScanTasks("10.0.0.0/8"); err == nil {
		t.Fatal("unbounded range accepted")
	}
}
