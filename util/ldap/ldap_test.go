package ldaputil

import (
	"crypto/tls"
	"net"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
)

// The server only does the TLS handshake, so a client that accepts its certificate
// fails later, at the search, and one that does not fails on the certificate.
func TestInsecureTLSIsOptIn(t *testing.T) {
	web := httptest.NewTLSServer(nil)
	cert := web.TLS.Certificates[0]
	web.Close()
	listener, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert}})
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go func() {
				_ = conn.(*tls.Conn).Handshake()
				_ = conn.Close()
			}()
		}
	}()

	host, portText, _ := net.SplitHostPort(listener.Addr().String())
	port, _ := strconv.Atoi(portText)
	for _, insecure := range []bool{false, true} {
		_, err := FetchVlessFlags(Config{Host: host, Port: port, UseTLS: true, InsecureTLS: insecure})
		if err == nil {
			t.Fatal("a server that only handshakes cannot answer a search")
		}
		if refused := strings.Contains(err.Error(), "certificate"); refused == insecure {
			t.Errorf("InsecureTLS=%v: %v", insecure, err)
		}
	}
}
