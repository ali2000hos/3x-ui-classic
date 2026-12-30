package service

import (
	"crypto/sha1"
	"encoding/base64"
	"encoding/json"
	"github.com/mhsanaei/3x-ui/v2/database/model"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestInboundHealthLocalOnly(t *testing.T) {
	for _, s := range []string{"example.org", "192.0.2.1", "/run/thing", "@socket"} {
		if localEndpoint(s, 1234) != "" {
			t.Fatal(s)
		}
	}
	for _, network := range []string{"grpc", "ws"} {
		in := &model.Inbound{Port: 443, StreamSettings: `{"network":"` + network + `","security":"tls","tlsSettings":{"alpn":["h3"]}}`}
		if _, err := transportCheck(in); err == nil {
			t.Fatal(network)
		}
	}
	if _, err := transportCheck(&model.Inbound{Port: 443, Protocol: model.VMESS, StreamSettings: `{"network":"tcp","security":"reality"}`}); err == nil {
		t.Fatal("VMess with REALITY")
	}
	in := &model.Inbound{Port: 443, StreamSettings: `{"network":"grpc","security":"tls","tlsSettings":{"alpn":["h2"]}}`}
	if _, err := transportCheck(in); err != nil {
		t.Fatal(err)
	}
	if got := InboundHealth(t.Context(), in); got[len(got)-1].State != "skip" {
		t.Fatal(got)
	}
}
func TestInboundHealthTransportEvidence(t *testing.T) {
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/ws" && r.Header.Get("Upgrade") == "websocket" {
			sum := sha1.Sum([]byte(r.Header.Get("Sec-WebSocket-Key") + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"))
			w.Header().Set("Connection", "Upgrade")
			w.Header().Set("Upgrade", "websocket")
			w.Header().Set("Sec-WebSocket-Accept", base64.StdEncoding.EncodeToString(sum[:]))
			w.WriteHeader(101)
			return
		}
		w.WriteHeader(404)
	})
	srv := httptest.NewServer(h)
	defer srv.Close()
	in := &model.Inbound{Port: srv.Listener.Addr().(*net.TCPAddr).Port, Enable: true, Listen: "127.0.0.1", Protocol: "vless"}
	for _, tc := range []struct{ raw, key, state string }{
		{`{"network":"ws","wsSettings":{"path":"/ws"}}`, "WS", "ok"},
		{`{"network":"ws"}`, "WS", "fail"},
		{`{"network":"xhttp"}`, "XHTTP", "partial"},
		{`{"network":"grpc"}`, "gRPC", "skip"},
	} {
		in.StreamSettings = tc.raw
		steps := InboundHealth(t.Context(), in)
		last := steps[len(steps)-1]
		if last.Check != tc.key || last.State != tc.state {
			t.Fatal(steps)
		}
	}
	tlsSrv := httptest.NewTLSServer(h)
	defer tlsSrv.Close()
	in.Port = tlsSrv.Listener.Addr().(*net.TCPAddr).Port
	in.StreamSettings = `{"network":"grpc","security":"tls"}`
	steps := InboundHealth(t.Context(), in)
	if last := steps[len(steps)-1]; last.Check != "TLS" || last.State != "fail" {
		t.Fatal(steps)
	}
}

func TestXHTTPDownload(t *testing.T) {
	for _, tc := range []struct {
		mode, settings string
		valid          bool
	}{
		{"auto", `{"address":"down.example","port":443}`, true},
		{"packet-up", `{"address":"2001:db8::1","port":1234,"security":"tls","tlsSettings":{"alpn":["h2"]}}`, true},
		{"stream-one", `{"address":"down.example","port":443}`, false},
		{"auto", `{"address":"https://example.org","port":443}`, false},
		{"auto", `{"address":"192.168.11.300","port":443}`, false},
		{"auto", `{"address":"::1","port":443.5}`, false},
		{"auto", `{"address":"::1","port":65536}`, false},
		{"auto", `{"address":"::1","port":443,"security":"tls","tlsSettings":{"alpn":["bad"]}}`, false},
		{"auto", `{"address":"::1","port":443,"security":"tls","tlsSettings":{"certificates":[]}}`, false},
		{"auto", `{"address":"::1","port":443,"network":"ws"}`, false},
		{"auto", `{"address":"::1","port":443,"security":"reality","realitySettings":{"shortId":"aaa"}}`, false},
		{"auto", `{"address":"::1","port":443,"security":"reality","realitySettings":{"serverName":"example.org","publicKey":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA","shortId":"12ab"}}`, true},
		{"auto", `{"address":"::1","port":443,"xhttpSettings":{"downloadSettings":{}}}`, false},
		{"auto", `{"address":"::1","port":443,"xhttpSettings":{"extra":{"xmux":{"maxConcurrency":"1-2"}}}}`, true},
		{"auto", `{"address":"::1","port":443,"xhttpSettings":{"extra":{"downloadSettings":{}}}}`, false},
		{"auto", `{"address":"::1","port":443,"xhttpSettings":{"extra":"x"}}`, false},
	} {
		in := &model.Inbound{Port: 443, StreamSettings: `{"network":"xhttp","xhttpSettings":{"mode":"` + tc.mode + `","downloadSettings":` + tc.settings + `}}`}
		if _, err := transportCheck(in); (err == nil) != tc.valid {
			t.Errorf("%s %s: %v", tc.mode, tc.settings, err)
		}
	}
}

func TestXHTTPDownloadExtra(t *testing.T) {
	var stream map[string]any
	if err := json.Unmarshal([]byte(`{"network":"xhttp","xhttpSettings":{"path":"/up","downloadSettings":{"address":"::1","port":443,"xhttpSettings":{"path":"/down","extra":{"path":"/ignored","xmux":{"maxConcurrency":"1-2"}}}}}}`), &stream); err != nil {
		t.Fatal(err)
	}
	if err := NormalizeXHTTPDownload(stream); err != nil {
		t.Fatal(err)
	}
	down := stream["xhttpSettings"].(map[string]any)["downloadSettings"].(map[string]any)["xhttpSettings"].(map[string]any)
	if down["path"] != "/down" || down["xmux"] == nil || down["extra"] != nil {
		t.Fatal(down)
	}
}
