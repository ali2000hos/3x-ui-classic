package coremgr

import (
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"strings"
	"testing"

	"github.com/mhsanaei/3x-ui/v2/internal/util/wireguard"
)

func TestProtonCatalog(t *testing.T) {
	private, key, _ := wireguard.GenerateWireguardKeypair()
	_, other, _ := wireguard.GenerateWireguardKeypair()
	profile := MullvadRelay{endpoint: "192.0.2.1:51820", gateway: "10.2.0.1", key: key}.profile(private, "10.2.0.2/32")
	base := Instance{Name: "one", Port: 13284, Kind: VPN, Options: map[string]string{"provider": "proton", "profile": profile, "method": "wireguard"}}
	bundle := fmt.Sprintf(`[{"Status":1,"Tier":0,"Servers":[{"Status":1,"Domain":"ch.protonvpn.net","EntryIP":"192.0.2.2","X25519PublicKey":%q,"EntryPerProtocol":{"WireGuardTCP":{"IPv4":"192.0.2.3","Ports":[8443]}}}]},{"Status":1,"Tier":2,"Servers":[{"Status":1,"Domain":"ch.protonvpn.net","EntryIP":"192.0.2.4","X25519PublicKey":%q}]}]`, other, other)
	directory := "{}"
	client := &http.Client{Transport: transferStub(func(req *http.Request) (*http.Response, error) {
		if req.Method != "GET" || len(req.Header) > 0 || req.Body != nil {
			t.Fatal("credentials in request")
		}
		switch req.URL.String() {
		case protonBundled:
			return testArchive(bundle).RoundTrip(req)
		case protonDirectory:
			return testArchive(directory).RoundTrip(req)
		}
		t.Fatal("wrong catalog")
		return nil, nil
	})}
	for _, tcp := range []bool{false, true} {
		target := "192.0.2.2"
		if tcp {
			base.Options["method"] = "wg-tcp"
			target = "192.0.2.3"
		}
		next, id, err := protonDynamic(t.Context(), client, base, nil)
		if err != nil || id != target || base.Options["profile"] != profile || !strings.Contains(next.Options["profile"], other) || !strings.Contains(next.Options["profile"], private) {
			t.Fatal(id, err)
		}
		if tcp && next.Options["extra"] != `{"endpoint":"192.0.2.3:8443"}` {
			t.Fatal("TCP override lost")
		}
		if _, _, err := protonDynamic(t.Context(), client, base, map[string]bool{target: true}); err == nil {
			t.Fatal("selected paid or skipped peer")
		}
	}
	directory = fmt.Sprintf(`{"version":4,"servers":[{"vpn":"wireguard","hostname":"fr.protonvpn.net","ips":["192.0.2.1"],"wgpubkey":%q}]}`, key)
	if _, id, e := protonDynamic(t.Context(), client, base, map[string]bool{"192.0.2.3": true}); e != nil || id != "192.0.2.4" {
		t.Fatal(id, e)
	}
	bundle = strings.ReplaceAll(bundle, "192.0.2.", "127.0.0.")
	if _, _, e := protonDynamic(t.Context(), client, base, nil); e == nil {
		t.Fatal("loopback accepted")
	}
	if path := os.Getenv("PROTON_BUNDLE"); path != "" {
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		bundle = string(data)
		for _, method := range []string{"wireguard", "wg-tcp"} {
			base.Options["method"] = method
			next, _, e := protonDynamic(t.Context(), client, base, nil)
			if e != nil {
				t.Fatal(e)
			}
			raw, _, err := providerConfig(next, false)
			var cfg map[string]any
			if err != nil || json.Unmarshal([]byte(raw), &cfg) != nil {
				t.Fatal("invalid configuration", err)
			}
			providerTestCore(t, "check", cfg)
		}
	}
}
