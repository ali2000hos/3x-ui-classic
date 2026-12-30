package coremgr

import (
	"maps"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestDynamicOpenVPN(t *testing.T) {
	base := nordFixture()
	profile, _ := providerTestOVPN(t, "udp", 11946)
	profile = strings.Split(profile, "<cert>")[0] + "auth-user-pass\n"
	profile = strings.NewReplacer("127.0.0.1", "192.0.2.1", "proto udp4", "proto udp", "vpn.example.org name", "CN=de1.nordvpn.com").Replace(profile)
	base.Options["profile"] = profile
	base.Options["accountID"] = "test"
	base.Options["city"] = "old"
	original := maps.Clone(base.Options)
	const catalog = `[
 {"hostname":"de1.nordvpn.com","status":"online","technologies":[{"identifier":"openvpn_udp","pivot":{"status":"online"}}]},
 {"hostname":"de2.nordvpn.com","status":"online","technologies":[{"identifier":"openvpn_udp","pivot":{"status":"online"}}]},
 {"hostname":"de3.nordvpn.com","status":"online","technologies":[{"identifier":"openvpn_udp","pivot":{"status":"online"}}]},
 {"hostname":"de4.nordvpn.com","status":"online","technologies":[{"identifier":"openvpn_tcp","pivot":{"status":"online"}}]}]`
	calls := 0
	c := &http.Client{Transport: transferStub(func(r *http.Request) (*http.Response, error) {
		calls++
		if len(r.Header) > 0 || r.Method != "GET" || r.Body != nil {
			t.Fatal("credentials in public request")
		}
		if strings.HasPrefix(r.URL.String(), nordCatalog) {
			return testArchive(catalog).RoundTrip(r)
		}
		if r.URL.String() != "https://downloads.nordcdn.com/configs/files/ovpn_udp/servers/de3.nordvpn.com.udp.ovpn" {
			t.Fatal("unexpected relay")
		}
		return testArchive(strings.Replace(profile, "de1.", "de3.", 1)).RoundTrip(r)
	})}
	skip := map[string]bool{"de2.nordvpn.com/udp": true}
	next, id, err := dynamicOpenVPN(t.Context(), c, base, skip)
	if err != nil || id != "de3.nordvpn.com/udp" || !strings.Contains(next.Options["profile"], "CN=de3.") || next.Options["accountID"] != "test" || next.Options["extra"] != base.Options["extra"] || next.Options["city"] != "" || !maps.Equal(original, base.Options) {
		t.Fatal("dynamic relay or account changed", err)
	}
	skip[id] = true
	if x, _, e := dynamicOpenVPN(t.Context(), c, base, skip); e == nil || x.Options != nil || calls != 3 {
		t.Fatal("reselected a failed or current relay")
	}
	for key, value := range map[string]string{"extra": "", "provider": "custom", "method": "wireguard", "revoked": "yes", "profile": "bad"} {
		base.Options = maps.Clone(original)
		base.Options[key] = value
		if x, _, e := dynamicOpenVPN(t.Context(), c, base, nil); e == nil || x.Options != nil || calls != 3 {
			t.Fatal("invalid source", key)
		}
	}
}

func TestDynamicOpenVPNFixtures(t *testing.T) {
	for _, provider := range []string{"proton", "torguard", "windscribe", "surfshark"} {
		t.Run(provider, func(t *testing.T) {
			var c *http.Client
			switch provider {
			case "torguard":
				c = tgTestClient(t)
			case "windscribe":
				c = windscribeFixture(t)
			case "surfshark":
				path := os.Getenv("SURFSHARK_ARCHIVE")
				if path == "" {
					t.Skip("requires saved Surfshark catalog")
				}
				data, e := os.ReadFile(path)
				if e != nil {
					t.Fatal(e)
				}
				c = &http.Client{Transport: testArchive(data)}
			case "proton":
				path := os.Getenv("PROTON24")
				if path == "" {
					t.Skip("requires pinned Proton public materials")
				}
				c = &http.Client{Transport: transferStub(func(r *http.Request) (*http.Response, error) {
					if strings.HasSuffix(r.URL.Path, "/protonvpn.json") {
						return testArchive(`{"version":4,"servers":[{"vpn":"openvpn","hostname":"node.protonvpn.net","ips":["192.0.2.1","192.0.2.2"],"tcp":true,"udp":true}]}`).RoundTrip(r)
					}
					if !strings.HasPrefix(r.URL.String(), protonSource) {
						t.Fatal("unknown source")
					}
					data, err := os.ReadFile(filepath.Join(path, filepath.Base(r.URL.Path)))
					if err != nil {
						t.Fatal(err)
					}
					return testArchive(data).RoundTrip(r)
				})}
			}
			base := nordFixture()
			base.Options["provider"] = provider
			profile, _ := providerTestOVPN(t, "tcp", 1443)
			ca, _, _ := strings.Cut(strings.Split(profile, "<ca>")[1], "</ca>")
			base.Options["profile"] = "client\ndev tun\nproto tcp\nremote 192.0.2.3 1443\nnobind\nremote-cert-tls server\nauth-user-pass\n<ca>" + ca + "</ca>\n"
			first, id, e := dynamicOpenVPN(t.Context(), c, base, nil)
			if e != nil {
				t.Fatal(e)
			}
			second, next, e := dynamicOpenVPN(t.Context(), c, first, map[string]bool{id: true})
			if e != nil || id == "" || next == "" || next == id || second.Options["profile"] == first.Options["profile"] {
				t.Fatal("failed to rotate", e)
			}
			ep, e := providerEndpoint("openvpn", second.Options["profile"], second.Options["extra"])
			if e != nil || ep["network"] != "tcp" {
				t.Fatal("transport changed", e)
			}
			checkTorGuardProfile(t, second)
		})
	}
}
