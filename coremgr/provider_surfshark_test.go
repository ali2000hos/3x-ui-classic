package coremgr

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"strings"
	"testing"
)

func TestSurfsharkArchive(t *testing.T) {
	path := os.Getenv("SURFSHARK_ARCHIVE")
	if path == "" {
		t.Skip("set SURFSHARK_ARCHIVE to the public Surfshark ZIP")
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	c := &http.Client{Transport: testArchive(raw)}
	files, err := surfsharkRelays(t.Context(), c)
	if err != nil {
		t.Fatal(err)
	}
	creds := fmt.Sprintf(`{"username":"fixture","password":%q}`, vpnTestSecret())
	checked := map[string]bool{}
	for name, f := range files {
		if _, err := surfsharkProfile(f, creds); err != nil {
			t.Fatal(name, err)
		}
		network := surfsharkName.FindStringSubmatch(name)[2]
		if checked[network] {
			continue
		}
		i, err := ProvisionSurfshark(t.Context(), c, Instance{Kind: VPN, Port: 22222, Options: map[string]string{"provider": "surfshark", "method": "openvpn", "extra": creds}}, name)
		if err != nil {
			t.Fatal(err)
		}
		data, _, err := providerConfig(i, false)
		var cfg map[string]any
		if err != nil || json.Unmarshal([]byte(data), &cfg) != nil {
			t.Fatal("generated config", err)
		}
		providerTestCore(t, "check", cfg)
		checked[network] = true
	}
	if len(checked) != 2 {
		t.Fatal("missing transport")
	}
	t.Log("verified catalog profiles", len(files))
}

func TestSurfsharkSelection(t *testing.T) {
	const name = "de-fra.prod.surfshark.com_tcp.ovpn"
	fixture := func(names ...string) *http.Client {
		var b bytes.Buffer
		z := zip.NewWriter(&b)
		for _, n := range names {
			w, err := z.Create(n)
			if err != nil {
				t.Fatal(err)
			}
			fmt.Fprintln(w, "invalid")
		}
		if err := z.Close(); err != nil {
			t.Fatal(err)
		}
		return &http.Client{Transport: testArchive(b.Bytes())}
	}
	for _, c := range []*http.Client{fixture(name, name), fixture("../" + name), fixture("wrong"), {Transport: testArchive("bad")}} {
		if _, err := ListSurfsharkRelays(t.Context(), c); err == nil {
			t.Fatal("bad catalog accepted")
		}
	}
	second := strings.Replace(name, "tcp", "udp", 1)
	c := fixture(second, name)
	list, err := ListSurfsharkRelays(t.Context(), c)
	if err != nil || len(list) != 2 || list[0] != name {
		t.Fatal(list, err)
	}
	i := Instance{Kind: VPN, Options: map[string]string{"provider": "surfshark", "method": "openvpn", "extra": `{"username":"fixture","password":"redacted"}`}}
	for _, candidate := range []string{"", name, "https://example.test", "be-bru.prod.surfshark.com_tcp.ovpn"} {
		if result, err := ProvisionSurfshark(t.Context(), c, i, candidate); err == nil || result.Options != nil || strings.Contains(err.Error(), "redacted") {
			t.Fatal("unsafe provisioning result")
		}
	}
}
func TestSurfsharkRemoteBinding(t *testing.T) {
	raw, _ := providerTestOVPN(t, "tcp", 1443)
	ca, _, _ := strings.Cut(strings.Split(raw, "<ca>")[1], "</ca>")
	const host = "de-fra.prod.surfshark.com"
	const name = host + "_tcp.ovpn"
	fixture := func(server string) *http.Client {
		var b bytes.Buffer
		z := zip.NewWriter(&b)
		w, err := z.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		fmt.Fprintf(w, "client\ndev tun\nproto tcp\nremote %s 1443\nnobind\nremote-cert-tls server\nauth-user-pass\nfast-io\n<ca>%s</ca>\n", server, ca)
		if err := z.Close(); err != nil {
			t.Fatal(err)
		}
		return &http.Client{Transport: transferStub(func(r *http.Request) (*http.Response, error) {
			if r.URL.String() != surfsharkArchive || r.Header.Get("Authorization") != "" || r.Body != nil {
				t.Fatal("unexpected public request")
			}
			return testArchive(b.Bytes()).RoundTrip(r)
		})}
	}
	i := Instance{Kind: VPN, Options: map[string]string{"provider": "surfshark", "method": "openvpn", "extra": fmt.Sprintf(`{"username":"fixture","password":%q}`, vpnTestSecret())}}
	for _, wrong := range []string{"example.org", "nl-ams.prod.surfshark.com", host + " 1443\nup bad\nremote " + host} {
		if _, err := ProvisionSurfshark(t.Context(), fixture(wrong), i, name); err == nil {
			t.Fatal("wrong remote or script accepted")
		}
	}
	created, err := ProvisionSurfshark(t.Context(), fixture(host), i, name)
	if err != nil || created.Options["profile"] == "" || i.Options["profile"] != "" {
		t.Fatal("provision", err)
	}
}
