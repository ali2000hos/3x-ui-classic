package coremgr

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"
)

func vpnGateIdentity(t *testing.T) (cert, key string) {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	c := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "fixture"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true}
	der, err := x509.CreateCertificate(rand.Reader, c, c, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := x509.MarshalPKCS8PrivateKey(k)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})), string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: raw}))
}

func TestVPNGate(t *testing.T) {
	cert, key := vpnGateIdentity(t)
	otherCert, otherKey := vpnGateIdentity(t)
	row := func(name, ip, country, remote, extra, cert, key string) string {
		file := fmt.Sprintf("dev tun\r\nproto tcp\r\nremote %s 443\r\ncipher AES-128-CBC\r\ndata-ciphers AES-128-CBC\r\nauth SHA1\r\n%snobind\r\nclient\r\n<ca>\n%s</ca>\n<cert>\n%s</cert>\n<key>\n%s</key>\n", remote, extra, cert, cert, key)
		return name + "," + ip + ",1,2,3,Country," + country + ",4,5,6,7,2weeks,\"owner,," + base64.StdEncoding.EncodeToString([]byte(file)) + "\r\n"
	}
	list := "*vpn_servers\r\n#HostName,IP,Score,Ping,Speed,CountryLong,CountryShort,NumVpnSessions,Uptime,TotalUsers,TotalTraffic,LogType,Operator,Message,OpenVPN_ConfigData_Base64\r\n" +
		row("public-vpn-1", "219.100.37.60", "JP", "219.100.37.60", "", cert, key) +
		row("public-vpn-2", "198.51.100.7", "KR", "198.51.100.7", "", cert, key) + // a volunteer with the name of an official relay
		row("kr2", "198.51.100.8", "KR", "198.51.100.8", "", cert, key) +
		row("moved", "198.51.100.9", "US", "203.0.113.9", "", cert, key) +
		row("hook", "198.51.100.10", "US", "198.51.100.10", "up /bin/sh\r\n", cert, key) +
		row("private", "10.0.0.1", "US", "10.0.0.1", "", cert, key) +
		row("identity", "198.51.100.11", "US", "198.51.100.11", "", otherCert, otherKey) + "*\r\n"
	c := &http.Client{Transport: transferStub(func(req *http.Request) (*http.Response, error) {
		if req.URL.String() != vpnGateList || req.Body != nil || req.Header.Get("Authorization") != "" {
			t.Fatal("unexpected request")
		}
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(list))}, nil
	})}
	countries, err := ListVPNGateCountries(t.Context(), c)
	if err != nil || strings.Join(countries, ",") != "KR,JP" {
		t.Fatal(countries, err)
	}
	i := Instance{Kind: VPN, Name: "gate", Port: 20001, Options: map[string]string{"provider": "vpngate", "method": "openvpn"}}
	for choice, want := range map[string]string{"": "219.100.37.60", "KR": "198.51.100.7 198.51.100.8"} {
		got, err := ProvisionVPNGate(t.Context(), c, i, choice)
		if err != nil {
			t.Fatal(err)
		}
		raw, _, err := providerConfig(got, false)
		if err != nil {
			t.Fatal(err)
		}
		var cfg struct {
			Endpoints []struct {
				Server       string
				Servers      []struct{ Server string }
				AuthRetry    string   `json:"auth_retry"`
				Ciphers      []string `json:"data_ciphers"`
				RemoteRandom bool     `json:"remote_random"`
				TLS          struct {
					Name string `json:"server_name"`
					Type string `json:"server_name_type"`
				}
			}
		}
		if json.Unmarshal([]byte(raw), &cfg) != nil {
			t.Fatal("config")
		}
		e := cfg.Endpoints[0]
		hosts := []string{e.Server}
		if len(e.Servers) > 0 {
			hosts = nil
			for _, s := range e.Servers {
				hosts = append(hosts, s.Server)
			}
			if !e.RemoteRandom {
				t.Fatal("relays in a fixed order")
			}
		}
		if strings.Join(hosts, " ") != want || e.AuthRetry != "nointeract" || e.TLS.Name != "opengw.net" || e.TLS.Type != "name" || len(e.Ciphers) != 3 || got.Options["country"] == "" || i.Options["profile"] != "" {
			t.Fatal(choice, hosts, e.AuthRetry, e.Ciphers, e.TLS)
		}
	}
	for _, choice := range []string{"US", "kr", "KR\nup x"} {
		if _, err := ProvisionVPNGate(t.Context(), c, i, choice); err == nil {
			t.Fatal("accepted", choice)
		}
	}
}

func TestVPNGateCheck(t *testing.T) {
	gate := Instance{Kind: VPN, Options: map[string]string{"provider": "vpngate", "method": "openvpn", "profile": "remote 1.1.1.1 443\nremote 1.1.1.2 443\n"}}
	c := &child{started: time.Now().Add(-time.Hour), attempted: true}
	if c.vpnGateDue(Instance{Kind: VPN, Options: map[string]string{"provider": "nord"}}) || !c.vpnGateDue(gate) || c.vpnGateDue(gate) || dynamicSupported(gate) {
		t.Fatal("wrong instances or times")
	}
	c.vpnGateChecked(true)
	if c.vpnGateChecked(false); !c.attempted {
		t.Fatal("one lost check restarts the core")
	}
	c.relaySeen = time.Now().Add(-vpnGateGiveUp - time.Second)
	if c.vpnGateChecked(false); c.attempted || !c.due(gate) || len(c.events) != 1 {
		t.Fatal("a silent relay stays", c.events)
	}
	c.attempted, c.started = true, time.Now()
	if c.vpnGateChecked(false); !c.attempted {
		t.Fatal("no time to connect after a start")
	}

	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	gate.Port = l.Addr().(*net.TCPAddr).Port
	for _, code := range []byte{0, 1} {
		go func() {
			conn, err := l.Accept()
			if err != nil {
				return
			}
			defer conn.Close()
			io.ReadFull(conn, make([]byte, 3))
			conn.Write([]byte{5, 0})
			io.ReadFull(conn, make([]byte, 10))
			conn.Write([]byte{5, code, 0, 1, 0, 0, 0, 0, 0, 0})
		}()
		if vpnGateAnswers(gate) != (code == 0) {
			t.Fatal("reply", code)
		}
	}
}

// VPNGATE_FIXTURE is a saved copy of the public list.
func TestVPNGateLive(t *testing.T) {
	file := os.Getenv("VPNGATE_FIXTURE")
	if file == "" {
		t.Skip("requires a saved public server list")
	}
	c := &http.Client{Transport: transferStub(func(*http.Request) (*http.Response, error) {
		f, err := os.Open(file)
		return &http.Response{StatusCode: 200, Body: f}, err
	})}
	relays, err := vpnGateRelays(t.Context(), c)
	if err != nil || len(relays) < 20 {
		t.Fatal(len(relays), err)
	}
	countries, _ := ListVPNGateCountries(t.Context(), c)
	for _, country := range append(countries, "") {
		i, err := ProvisionVPNGate(t.Context(), c, Instance{Kind: VPN, Name: "gate", Port: 20001, Options: map[string]string{"provider": "vpngate", "method": "openvpn"}}, country)
		if err != nil {
			t.Fatal(country, err)
		}
		t.Log(country, strings.Count(i.Options["profile"], "\nremote "))
	}
}
