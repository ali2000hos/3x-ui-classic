package coremgr

import (
	"crypto/rand"
	"encoding/json"
	"io"
	"maps"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

func firefoxTestProfile() Instance {
	return Instance{Kind: "firefox", Name: "firefox-local", Version: "v1.0.24", Port: 23100, Options: map[string]string{"method": "firefox-h2", "country": "DE", "profile": `{"refresh_token":"` + rand.Text() + `"}`}}
}

func TestFirefoxProfile(t *testing.T) {
	for _, arch := range []string{"amd64", "arm64", "armv7"} {
		if len(firefoxReleases("linux", arch)) != 2 {
			t.Fatal(arch)
		}
	}
	if len(firefoxReleases("linux", "arm"))+len(firefoxReleases("darwin", "amd64")) != 0 {
		t.Fatal("unsupported platform")
	}
	i := firefoxTestProfile()
	for k, v := range map[string]string{"method": "h2", "country": "bad", "account": "a\nb", "dashboard": "true", "server": "127.0.0.1", "password": "forbidden", "profile": "{}"} {
		bad := i
		bad.Options = maps.Clone(i.Options)
		bad.Options[k] = v
		if validateFirefox(bad) == nil {
			t.Fatal("accepted", k)
		}
	}
	for _, raw := range []string{strings.TrimSuffix(i.Options["profile"], "}") + `,"password":"forbidden"}`, i.Options["profile"] + "{}", `{"session_token":"forbidden"}`, strings.Repeat("x", 16385)} {
		if _, err := firefoxCredentials(raw); err == nil || strings.Contains(err.Error(), "forbidden") {
			t.Fatal("invalid secret handling")
		}
	}
	dir := t.TempDir()
	base := filepath.Join(dir, "arman")
	file := filepath.Join(base, "accounts", "000000000001", "credentials.json")
	for j, method := range firefoxMethods {
		i.Options["method"] = method
		spec, err := prepareFirefox(i, dir, "")
		if err != nil {
			t.Fatal(err)
		}
		conf, err := os.ReadFile(filepath.Join(base, "config.json"))
		if err != nil {
			t.Fatal(err)
		}
		var c struct {
			Proxy     struct{ Listen, Transport, Country string }
			Dashboard struct{ Enabled bool }
		}
		if json.Unmarshal(conf, &c) != nil || c.Proxy.Listen != "127.0.0.1:23100" || c.Proxy.Transport != strings.TrimPrefix(method, "firefox-") || c.Proxy.Country != "DE" || c.Dashboard.Enabled {
			t.Fatal("unsafe config")
		}
		if strings.Contains(string(conf)+strings.Join(spec.Args, "")+strings.Join(spec.Env, ""), "refresh_token") {
			t.Fatal("unexpected credential reference")
		}
		info, err := os.Stat(file)
		if err != nil || info.Mode().Perm() != 0600 {
			t.Fatal("credential permissions")
		}
		if j == 0 {
			if err := os.WriteFile(file, []byte("rotated"), 0600); err != nil {
				t.Fatal(err)
			}
		} else if b, _ := os.ReadFile(file); string(b) != "rotated" {
			t.Fatal("discarded rotated secret")
		}
	}
	i.Options["profile"] = firefoxTestProfile().Options["profile"]
	if _, err := prepareFirefox(i, dir, ""); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(file); string(b) == "rotated" {
		t.Fatal("reused another account")
	}
}

// Run only in an isolated Linux test container. Arman's network watcher
// waits offline without a default route. A chroot without procfs exercises
// its real local listener while the container still has no external network.
func TestFirefoxLocalCLI(t *testing.T) {
	fixtures := os.Getenv("ARMAN24")
	if fixtures == "" {
		t.Skip("set ARMAN24 in isolated Linux Docker")
	}
	m, err := New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	i := firefoxTestProfile()
	for _, r := range drivers["firefox"].Releases {
		i.Version = r.Version
		dnsTestInstall(t, m, filepath.Join(fixtures, r.Version), i)
		dir := m.bin(i.Kind, r.Version)
		for _, method := range firefoxMethods {
			t.Run(r.Version+"/"+method, func(t *testing.T) {
				i.Options["method"] = method
				i.Port = gostTestPort(t)
				spec, err := prepareFirefox(i, dir, "")
				if err != nil {
					t.Fatal(err)
				}
				args := spec.Args
				args[len(args)-1] = "/arman"
				cmd := exec.Command("chroot", append([]string{dir, "/core"}, args...)...)
				if err := cmd.Start(); err != nil {
					t.Fatal(err)
				}
				defer func() { cmd.Process.Kill(); cmd.Wait() }()
				deadline := time.Now().Add(4 * time.Second)
				for !probe(i) {
					if time.Now().After(deadline) {
						t.Fatal("no SOCKS5 handshake")
					}
					time.Sleep(40 * time.Millisecond)
				}
			})
		}
	}
	i.Version = "v1.0.24"
	for _, action := range []string{"create", "start", "switch", "rollback", "stop"} {
		if action == "switch" {
			i.Version = "v1.0.22"
		}
		if _, err := m.ConfirmedAction(action, i, true); err != nil {
			t.Fatal(action, err)
		}
	}
	snap := m.Snapshot()
	if len(snap.Instances) != 1 || snap.Instances[0].Version != "v1.0.24" || snap.Instances[0].Options["profile"] != "" || snap.Instances[0].Running {
		t.Fatal("rollback or redaction failed")
	}
}

func TestFirefoxOfflineExport(t *testing.T) {
	if _, err := exec.LookPath("python3"); err != nil {
		t.Skip("operator helper requires Python 3")
	}
	if _, err := exec.LookPath("sh"); err != nil {
		t.Skip("operator helper requires sh")
	}
	home := t.TempDir()
	input, output := filepath.Join(home, "credentials.json"), filepath.Join(home, "export.json")
	refresh := rand.Text()
	raw, _ := json.Marshal(map[string]string{"password": rand.Text(), "refresh_token": refresh, "session_token": rand.Text(), "access_token": rand.Text()})
	if err := os.WriteFile(input, raw, 0600); err != nil {
		t.Fatal(err)
	}
	run := func() error {
		console, err := exec.Command("sh", "../scripts/firefox-profile.sh", "--from-file", input, output).CombinedOutput()
		if strings.Contains(string(console), refresh) {
			t.Fatal("secret printed")
		}
		return err
	}
	if err := run(); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(output)
	if err != nil || info.Mode().Perm() != 0600 {
		t.Fatal("unsafe export")
	}
	var profile map[string]string
	b, err := os.ReadFile(output)
	if err != nil || json.Unmarshal(b, &profile) != nil || len(profile) != 1 || profile["refresh_token"] != refresh {
		t.Fatal("export must contain only the refresh token")
	}
	if err := run(); err == nil {
		t.Fatal("overwrote an existing profile")
	}
}

func TestFirefoxCountryList(t *testing.T) {
	var data string
	c := &http.Client{Transport: transferStub(func(r *http.Request) (*http.Response, error) {
		if r.Method != "GET" || r.URL.String() != firefoxCountryURL || r.Header.Get("Authorization") != "" || r.Body != nil {
			t.Fatal("unexpected Firefox metadata request")
		}
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(data))}, nil
	})}
	row := func(attrs string) string {
		return "{" + attrs + `,"cities":[{"servers":[{"hostname":"gateway.example","port":443}]}]}`
	}
	data = `{"data":[` + strings.Join([]string{
		row(`"code":"US","filter_expression":"env.version|versionCompare(\"151.0a1\") >= 0"`),
		row(`"code":"xy","filter_expression":"unknown()"`), row(`"code":"CA","locked":true`),
		row(`"code":"REC"`), row(`"code":"JP","deleted":true`), row(`"code":"de"`), row(`"code":"DE"`),
		`{"code":"GB","cities":[{"servers":[{"hostname":"gateway.example","quarantined":true}]}]}`,
	}, ",") + `]}`
	codes, e := ListFirefoxCountries(t.Context(), c)
	if e != nil || !slices.Equal(codes, []string{"DE", "US"}) {
		t.Fatal("unexpected countries", codes, e)
	}
	for _, data = range []string{"{}", `{"data":[]}`, "invalid"} {
		if _, e = ListFirefoxCountries(t.Context(), c); e == nil {
			t.Fatal("accepted unusable list")
		}
	}
	if fixture := os.Getenv("FIREFOX_COUNTRY_FIXTURE"); fixture != "" {
		raw, err := os.ReadFile(fixture)
		if err != nil {
			t.Fatal(err)
		}
		data = string(raw)
		codes, e = ListFirefoxCountries(t.Context(), c)
		if e != nil || len(codes) == 0 || slices.Contains(codes, "REC") {
			t.Fatal("invalid Mozilla fixture", e)
		}
		t.Log("public Firefox country choices", codes)
	}
}
