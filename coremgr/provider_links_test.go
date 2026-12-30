package coremgr

import (
	"encoding/json"
	"net/http"
	"os"
	"strings"
	"testing"
)

func TestProviderLinkedCredentials(t *testing.T) {
	if os.Getenv("SB_RELEASE") == "" {
		t.Skip("requires verified sing-box")
	}
	client := tgTestClient(t)
	dir := t.TempDir()
	m, err := New(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	raw, e := os.ReadFile(os.Getenv("SB_RELEASE"))
	if e != nil {
		t.Fatal(e)
	}
	if e = m.Install(t.Context(), VPN, "1.14.12", &http.Client{Transport: testArchive(raw)}, false); e != nil {
		t.Fatal(e)
	}
	hosts, e := ListTorGuardRelays(t.Context(), client, "openvpn")
	if e != nil || len(hosts) < 2 {
		t.Fatal("catalog")
	}
	root, e := ProvisionTorGuard(t.Context(), client, tgTestInstance("openvpn"), hosts[0])
	if e != nil {
		t.Fatal(e)
	}
	root.Name = "primary"
	root.Version = "1.14.12"
	root.Port = 0
	if _, e = m.ConfirmedAction("create", root, true); e != nil {
		t.Fatal(e)
	}
	child := Instance{Name: "second", Kind: VPN, Version: root.Version, Options: map[string]string{"provider": "torguard", "method": "openvpn"}}
	build := func(i Instance) (Instance, error) { return ProvisionTorGuard(t.Context(), client, i, hosts[1]) }
	child.Options["profile"] = "untrusted"
	if m.CreateLinked(child, root.Name, build) == nil {
		t.Fatal("shared with imported destination")
	}
	delete(child.Options, "profile")
	if e = m.CreateLinked(child, root.Name, build); e != nil {
		t.Fatal(e)
	}
	if _, e = m.ConfirmedAction("delete", root, true); e == nil {
		t.Fatal("deleted dependency")
	}
	if _, e = m.ConfirmedAction("revokeVPN", root, false); e == nil {
		t.Fatal("no confirmation")
	}
	if _, e = m.ConfirmedAction("revokeVPN", root, true); e != nil {
		t.Fatal(e)
	}
	if _, e = m.ConfirmedAction("start", child, true); e == nil {
		t.Fatal("started revoked child")
	}
	root = m.instances[root.Name]
	blank := root
	blank.Options = map[string]string{"provider": "torguard", "method": "openvpn"}
	if _, e = m.ConfirmedAction("edit", blank, true); e != nil || m.instances[root.Name].Options["revoked"] == "" {
		t.Fatal("blank edit must keep revocation", e)
	}
	root.Options = map[string]string{"provider": "torguard", "method": "openvpn", "extra": tgTestInstance("openvpn").Options["extra"]}
	if _, e = m.ConfirmedAction("edit", root, true); e != nil {
		t.Fatal(e)
	}
	again, e := New(dir)
	if e != nil {
		t.Fatal(e)
	}
	defer again.Close()
	linked := again.instances[child.Name]
	if linked.Options["extra"] != root.Options["extra"] || linked.Options["accountID"] == "" || linked.Options["revoked"] != "" {
		t.Fatal("rotation not recovered")
	}
	visible, _ := json.Marshal(again.Snapshot())
	if strings.Contains(string(visible), "fixture") {
		t.Fatal("service credentials leaked")
	}
}

func TestProviderIKEGateway(t *testing.T) {
	for _, provider := range []string{"windscribe", "surfshark", "nord", "custom", "proton"} {
		for _, host := range []string{"127.0.0.1:11080", "127.0.0.1:1081", "localhost:11080", "203.0.113.1:11080", "127.0.0.1:80"} {
			profile, _ := json.Marshal(map[string]string{"server": host, "username": "test", "password": vpnTestSecret()})
			i := Instance{Kind: VPN, Port: 1081, Options: map[string]string{"method": "ikev2", "provider": provider, "profile": string(profile)}}
			raw, _, err := providerConfig(i, false)
			if (err == nil) != (provider != "proton" && host == "127.0.0.1:11080") || ProviderUDP(provider, "ikev2") {
				t.Fatal("gateway validation", provider, host, err)
			}
			if err == nil && (!strings.Contains(raw, `"network":"tcp"`) || !strings.Contains(raw, `"type":"socks"`)) {
				t.Fatal("wrong gateway")
			}
		}
	}
}
