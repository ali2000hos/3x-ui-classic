package coremgr

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func masterDNSPair(t *testing.T) (Instance, Instance) {
	t.Helper()
	var b [16]byte
	rand.Read(b[:])
	key := hex.EncodeToString(b[:])
	return Instance{Name: "master-server", Kind: "masterdns-server", Port: 15353, Options: map[string]string{"domain": "pair.example", "targetPort": "18888", "sharedKey": key}},
		Instance{Name: "master-client", Kind: "masterdns-client", Port: 19999, Options: map[string]string{"domain": "pair.example", "peerPort": "15353", "sharedKey": key}}
}

func TestMasterDNS(t *testing.T) {
	server, client := masterDNSPair(t)
	for _, i := range []Instance{server, client} {
		if len(masterDNSReleases(i.Kind, "darwin", "arm64")) != 0 || len(masterDNSReleases(i.Kind, "linux", "386")) != 0 || drivers[i.Kind].Proxy(i) {
			t.Fatal("unexpected platform or SOCKS mode")
		}
		for _, arch := range []string{"arm64", "amd64"} {
			pins := masterDNSReleases(i.Kind, "linux", arch)
			if len(pins) != 2 || pins[0].Version == pins[1].Version {
				t.Fatal("expected current and rollback versions")
			}
			for _, r := range pins {
				if b, e := hex.DecodeString(r.SHA256); e != nil || len(b) != 32 || len(r.Files) != 1 {
					t.Fatal("invalid release", arch)
				}
			}
		}
		dir := t.TempDir()
		key := i.Options["sharedKey"]
		spec, err := prepareMasterDNS(i, dir, "")
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(strings.Join(spec.Args, " "), key) {
			t.Fatal("key in arguments")
		}
		path := filepath.Join(dir, "master.toml")
		cfg, err := os.ReadFile(path)
		if err != nil || !strings.Contains(string(cfg), `PROTOCOL_TYPE = "TCP"`) || !strings.Contains(string(cfg), "DATA_ENCRYPTION_METHOD = 5") {
			t.Fatal("expected protected TCP mode")
		}
		if i.Kind == server.Kind {
			if strings.Contains(string(cfg), key) || !strings.Contains(string(cfg), `DNS_UPSTREAM_SERVERS = [""]`) {
				t.Fatal("server config")
			}
			path = filepath.Join(dir, "shared.key")
		}
		if st, e := os.Stat(path); e != nil || st.Mode().Perm() != 0600 {
			t.Fatal("unsafe credential file")
		}
		for _, bad := range []string{"", key + "a", " " + key[1:], "\n" + key[1:]} {
			i.Options["sharedKey"] = bad
			if validateMasterDNS(i) == nil {
				t.Fatal("invalid key accepted")
			}
		}
		i.Options["sharedKey"] = key
		i.Options["PROTOCOL_TYPE"] = "SOCKS5"
		if validateMasterDNS(i) == nil {
			t.Fatal("unexpected field accepted")
		}
	}
}

func TestMasterDNSLive(t *testing.T) {
	fixtures := os.Getenv("MASTERDNS_FIXTURES")
	if fixtures == "" || runtime.GOOS != "linux" {
		t.Skip("requires tagged MasterDnsVPN archives on Linux")
	}
	for n, pin := range drivers["masterdns-server"].Releases {
		t.Run(pin.Version, func(t *testing.T) {
			m, err := New(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			defer m.Close()
			server, client := masterDNSPair(t)
			server.Version, client.Version = pin.Version, pin.Version
			dnsTestTransfer(t, m, server, client, func(i Instance) {
				dnsTestInstall(t, m, filepath.Join(fixtures, pin.Version), i)
				if n != 0 {
					return
				}
				old := i
				old.Version = drivers[i.Kind].Releases[1].Version
				dnsTestInstall(t, m, filepath.Join(fixtures, old.Version), old)
				for _, op := range []string{"create", "switch", "rollback", "delete"} {
					x := i
					if op == "switch" {
						x = old
					}
					if _, err := m.ConfirmedAction(op, x, true); err != nil {
						t.Fatal(op, err)
					}
					if op == "rollback" {
						b, _ := json.Marshal(m.Snapshot())
						if strings.Contains(string(b), i.Options["sharedKey"]) || m.instances[i.Name].Version != pin.Version {
							t.Fatal("rollback or redaction failed")
						}
					}
				}
			})
		})
	}
}
