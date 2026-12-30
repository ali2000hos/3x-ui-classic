package coremgr

import (
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestWindscribeRelays(t *testing.T) {
	data := `{"data":[{"country_code":"US","status":1,"groups":[
 {"ovpn_x509":"test.windscribe.com","nodes":[{"hostname":"ok.example","ip":"192.0.2.2"},{"hostname":"loop.example","ip":"127.0.0.1"},{"hostname":"alternate.example","ip2":"192.0.2.8"},{"hostname":"other.example","ip3":"192.0.2.80"}]},
 {"ovpn_x509":"wrong.example","nodes":[{"hostname":"wrong.example","ip":"192.0.2.9"}]},
 {"ovpn_x509":"bad\\ncommand.windscribe.com","nodes":[{"hostname":"inject.example","ip":"192.0.2.10"}]}]}]}`
	calls := 0
	c := &http.Client{Transport: transferStub(func(req *http.Request) (*http.Response, error) {
		calls++
		if req.Header.Get("Authorization") != "" || req.Body != nil || req.URL.Scheme != "https" || req.Method != "GET" {
			t.Fatal("unexpected auth or request")
		}
		var body string
		switch req.URL.Host {
		case "assets.windscribe.com":
			body = data
		case "raw.githubusercontent.com":
			body = "modified"
		default:
			t.Fatal("unexpected host")
		}
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(body))}, nil
	})}
	list, e := ListWindscribeRelays(t.Context(), c)
	if e != nil || strings.Join(list, ",") != "alternate.example,ok.example" {
		t.Fatal(e)
	}
	i := Instance{Kind: VPN, Options: map[string]string{"provider": "windscribe", "method": "openvpn"}}
	if _, err := ProvisionWindscribe(t.Context(), c, i, "ok.example"); err == nil || calls != 1 {
		t.Fatal("accepted missing service credentials")
	}
	i.Options["extra"] = fmt.Sprintf(`{"username":"fixture","password":%q}`, vpnTestSecret())
	for _, host := range []string{"unknown.example", "loop.example", "other.example", "inject.example", "ok.example/path", "https://ok.example", "ok.example"} {
		if _, err := ProvisionWindscribe(t.Context(), c, i, host); err == nil {
			t.Fatal("accepted unlisted host or modified CA", host)
		}
	}
	data = strings.Replace(data, "alternate.example", "ok.example", 1)
	if _, err := ListWindscribeRelays(t.Context(), c); err == nil {
		t.Fatal("accepted conflicting duplicate host")
	}
}

func windscribeFixture(t *testing.T) *http.Client {
	base := os.Getenv("WINDSCRIBE_FIXTURE")
	if base == "" {
		t.Skip("requires saved public server list and pinned WSNet resources")
	}
	c := &http.Client{Transport: transferStub(func(req *http.Request) (*http.Response, error) {
		file := "winds.json"
		if strings.HasPrefix(req.URL.String(), windscribeSource) {
			file = "wsnet/resources/" + filepath.Base(req.URL.Path)
		} else if req.URL.Host != "assets.windscribe.com" {
			t.Fatal("unexpected host")
		}
		data, e := os.Open(filepath.Join(base, file))
		if e != nil {
			return nil, e
		}
		return &http.Response{StatusCode: 200, Body: data}, nil
	})}
	return c
}

func TestWindscribePublicFixture(t *testing.T) {
	c := windscribeFixture(t)
	list, err := ListWindscribeRelays(t.Context(), c)
	if err != nil || len(list) == 0 {
		t.Fatal(err)
	}
	t.Logf("compatible public Windscribe nodes %d", len(list))
	i := Instance{Kind: VPN, Name: "fixture", Port: 10000, Options: map[string]string{"provider": "windscribe", "method": "openvpn", "extra": fmt.Sprintf(`{"username":"fixture","password":%q}`, vpnTestSecret())}}
	for _, network := range []string{"udp", "tcp"} {
		next, e := ProvisionWindscribe(t.Context(), c, i, list[0]+"/"+network)
		if e != nil {
			t.Fatal(e)
		}
		if next.Options["country"] == "" || next.Options["city"] == "" || i.Options["profile"] != "" {
			t.Fatal("location or mutation")
		}
		raw, _, e := providerConfig(next, false)
		if e != nil {
			t.Fatal(e)
		}
		var cfg map[string]any
		if json.Unmarshal([]byte(raw), &cfg) != nil {
			t.Fatal("invalid configuration")
		}
		tls := cfg["endpoints"].([]any)[0].(map[string]any)["tls"].(map[string]any)
		block, _ := pem.Decode([]byte(tls["certificate"].(string)))
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil || cert.Subject.CommonName != "Windscribe Node CA X1" || tls["server_name_type"] != "name" || !strings.HasSuffix(tls["server_name"].(string), ".windscribe.com") {
			t.Fatal("missing server verification")
		}
		providerTestCore(t, "check", cfg)
	}
}
