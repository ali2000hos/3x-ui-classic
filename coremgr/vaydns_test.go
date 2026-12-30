package coremgr

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func vayTestPair(t *testing.T, serverVay, clientVay bool) (Instance, Instance) {
	t.Helper()
	s, c := dnsTestPair(t, "dnstt")
	if serverVay {
		s.Kind, s.Version = "vaydns-server", vayDNSVersion
		if !clientVay {
			s.Options["dnsttCompat"] = "true"
		}
	}
	if clientVay {
		c.Kind, c.Version = "vaydns-client", vayDNSVersion
		if !serverVay {
			c.Options["dnsttCompat"] = "true"
		}
	}
	return s, c
}

func TestVayDNSDriver(t *testing.T) {
	s, c := vayTestPair(t, true, true)
	for _, i := range []Instance{s, c} {
		d := drivers[i.Kind]
		for _, arch := range []string{"amd64", "arm64"} {
			r := vayDNSReleases(i.Kind, "linux", arch)
			if len(r) == 0 || r[0].Version != i.Version || !r[0].Raw || len(r[0].SHA256) != 64 || !strings.HasSuffix(r[0].URL, i.Kind+"-linux-"+arch) {
				t.Fatalf("invalid release for %s on %s", i.Kind, arch)
			}
		}
		if len(vayDNSReleases(i.Kind, "linux", "386")) != 0 || len(vayDNSReleases(i.Kind, "darwin", "arm64")) != 0 {
			t.Fatal("unexpected platform")
		}
		dir := t.TempDir()
		key, host, local := "publicKey", "peer", addr(c)
		if i.Kind == s.Kind {
			key, host, local = "privateKey", "listen", "127.0.0.1:"+s.Options["targetPort"]
		}
		for _, mode := range []string{"", "false", "true"} {
			i.Options["dnsttCompat"] = mode
			spec, err := d.Prepare(i, dir, "")
			if err != nil {
				t.Fatal(err)
			}
			if d.Proxy(i) || !slices.Contains(spec.Args, local) || !slices.Contains(spec.Args, "127.0.0.1:15353") || slices.Contains(spec.Args, "-dnstt-compat") != (mode == "true") || strings.Contains(strings.Join(spec.Args, " "), i.Options[key]) {
				t.Fatal("unexpected launch configuration")
			}
		}
		path := filepath.Join(dir, "vaydns.key")
		st, err := os.Stat(path)
		if err != nil || st.Mode().Perm() != 0600 {
			t.Fatal("insecure key file")
		}
		for field, value := range map[string]string{"dnsttCompat": "1", key: "xyz", host: "0.0.0.0", "fallback": "127.0.0.1:53", "domain": "-flag"} {
			old := i.Options[field]
			i.Options[field] = value
			if d.Validate(i) == nil {
				t.Fatalf("accepted %s", field)
			}
			if old == "" {
				delete(i.Options, field)
			} else {
				i.Options[field] = old
			}
		}
	}
}

func TestVayDNSLocalTransfer(t *testing.T) {
	fixtures := os.Getenv("DNS_CORE_FIXTURES")
	if fixtures == "" {
		t.Skip("set DNS_CORE_FIXTURES for pinned Linux binaries")
	}
	for _, pair := range []struct {
		name           string
		server, client bool
	}{
		{"native", true, true},
		{"dnstt-client", true, false},
		{"dnstt-server", false, true},
	} {
		t.Run(pair.name, func(t *testing.T) {
			s, c := vayTestPair(t, pair.server, pair.client)
			m, err := New(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			defer m.Close()
			dnsTestTransfer(t, m, s, c, func(i Instance) { dnsTestInstall(t, m, fixtures, i) })
		})
	}
}

func TestVayDNSClientRollback(t *testing.T) {
	fixtures := os.Getenv("DNS_CORE_FIXTURES")
	if fixtures == "" {
		t.Skip("set DNS_CORE_FIXTURES with a v0.2.8 subdirectory")
	}
	m, err := New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	s, c := vayTestPair(t, true, true)
	older := c
	older.Version = "v0.2.8"
	dnsTestInstall(t, m, fixtures, c)
	dnsTestInstall(t, m, filepath.Join(fixtures, older.Version), older)
	for _, action := range []string{"create", "switch", "rollback", "delete"} {
		req := older
		if action == "switch" {
			req = c
		}
		if _, err := m.Action(action, req); err != nil {
			t.Fatal(action, err)
		}
		if action != "delete" && m.Snapshot().Instances[0].Version != req.Version {
			t.Fatalf("%s failed", action)
		}
	}

	dnsTestTransfer(t, m, s, older, func(i Instance) {
		if i.Kind == s.Kind {
			dnsTestInstall(t, m, fixtures, i)
		}
	})
}
