package service

import (
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
)

func TestPiaOutbound(t *testing.T) {
	key := base64.StdEncoding.EncodeToString(make([]byte, 32))
	wg := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("pt") != "the-token" || r.URL.Query().Get("pubkey") == "" {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		_, _ = w.Write([]byte(`{"status":"OK","peer_ip":"10.1.2.3","server_key":"` + key + `","server_ip":"198.51.100.7","server_port":1337}`))
	}))
	defer wg.Close()
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/token" {
			if r.FormValue("username") != "p1" || r.FormValue("password") != "test-only" {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			_, _ = w.Write([]byte(`{"token":"the-token"}`))
			return
		}
		_, _ = w.Write([]byte(`{"regions":[{"id":"de","name":"Germany","country":"DE","servers":{"wg":[{"ip":"127.0.0.1","cn":"example.com"}]}},
			{"id":"off","name":"Off","offline":true,"servers":{"wg":[{"ip":"127.0.0.1","cn":"x"}]}}]}` + "\n\nc2lnbmF0dXJl"))
	}))
	defer api.Close()
	_, portText, _ := net.SplitHostPort(strings.TrimPrefix(wg.URL, "https://"))
	port, _ := strconv.Atoi(portText)
	s := &PiaService{tokenURL: api.URL + "/token", listURL: api.URL + "/list", addKeyPort: port}
	ca := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: wg.Certificate().Raw}))

	regions, err := s.Regions()
	if err != nil || len(regions) != 1 {
		t.Fatal(regions, err)
	}
	outbound, err := s.Outbound("p1", "test-only", "de", ca)
	if err != nil {
		t.Fatal(err)
	}
	got, _ := json.Marshal(outbound)
	for _, want := range []string{`"tag":"pia-de"`, `"10.1.2.3/32"`, `"198.51.100.7:1337"`} {
		if !strings.Contains(string(got), want) {
			t.Error("missing", want, string(got))
		}
	}
	if _, err := s.Outbound("p1", "wrong", "de", ca); err == nil {
		t.Error("a wrong password passed")
	}
	if _, err := s.Outbound("p1", "test-only", "de", "nothing"); err == nil {
		t.Error("no CA passed")
	}
}
