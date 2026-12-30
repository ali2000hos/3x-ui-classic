package coremgr

import (
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/goccy/go-yaml"
)

const forwardFixture = `[{"protocol":"tcp","port":24001,"target":"[::1]:80"},{"protocol":"udp","port":24001,"target":"example.com:53"}]`

func TestPaqetForwardConfig(t *testing.T) {
	for _, release := range paqetReleases("arm64") {
		i := paqetFixture("client")
		i.Version = release.Version
		i.Options["forward"] = forwardFixture
		i.Options["rcvwnd"] = "1024"
		i.Options["sndwnd"] = "128"
		dir := t.TempDir()
		if _, err := preparePaqet(i, dir, ""); err != nil {
			t.Fatal(err)
		}
		raw, err := os.ReadFile(filepath.Join(dir, "paqet.yaml"))
		if err != nil {
			t.Fatal(err)
		}
		var cfg struct {
			Forward   []struct{ Listen, Protocol, Target string }
			Socks5    []struct{ Listen string }
			Transport struct{ KCP struct{ Rcvwnd, Sndwnd int } }
		}
		if err = yaml.Unmarshal(raw, &cfg); err != nil {
			t.Fatal(err)
		}
		if len(cfg.Socks5) != 1 || cfg.Socks5[0].Listen != addr(i) || len(cfg.Forward) != 2 || cfg.Transport.KCP.Sndwnd != 128 || cfg.Transport.KCP.Rcvwnd != 1024 {
			t.Fatalf("unexpected %s listener or window settings", release.Version)
		}
		for n, r := range cfg.Forward {
			if r.Listen != "127.0.0.1:24001" || r.Protocol != []string{"tcp", "udp"}[n] || r.Target != []string{"[::1]:80", "example.com:53"}[n] {
				t.Errorf("wrong forward %d", n)
			}
		}
		// A bad edit must not overwrite the last valid private YAML.
		i.Options["forward"] = "invalid"
		if _, err = preparePaqet(i, dir, ""); err == nil {
			t.Fatal("accepted invalid edit")
		}
		saved, err := os.ReadFile(filepath.Join(dir, "paqet.yaml"))
		if err != nil || string(saved) != string(raw) {
			t.Fatal("lost config after bad edit")
		}
	}
}

func TestPaqetForwardValidation(t *testing.T) {
	for _, s := range []string{"localhost:80", "127.0.0.1:80", "[::1]:443", "[2001:db8::1]:65535", "example.test.:1"} {
		if !validPaqetTarget(s) {
			t.Errorf("valid destination rejected %q", s)
		}
	}
	for _, s := range []string{"", ":1", "a", "a:0", "a:1\n", "a:+1", "a:08", "x:65536", "1.2.3.456:80", "127.1:80", "a..b:3", "-host:22", "foo-:3", "[host]:80", "[::]:80", "[fe80::1%lo]:80", "0.0.0.0:53", "224.0.0.1:65535", "169.254.1.1:8080", "user@localhost:80", "http://example.test:80", "*.example:8080", strings.Repeat("a", 64) + ":80"} {
		if validPaqetTarget(s) {
			t.Errorf("invalid destination accepted %q", s)
		}
	}
	for _, s := range []string{"null", "[null]", "{}", forwardFixture + "[]", strings.Repeat(" ", 16385), strings.Replace(forwardFixture, "udp", "tcp", 1), strings.Replace(forwardFixture, "tcp", "both", 1), strings.Replace(forwardFixture, "24001", "1023", 1), strings.Replace(forwardFixture, "24001", "65536", 1), strings.Replace(forwardFixture, "24001", "13456", 1), strings.Replace(forwardFixture, "24001", `24001,"listen":"0.0.0.0"`, 1)} {
		i := paqetFixture("client")
		i.Options["forward"] = s
		if validatePaqet(i) == nil {
			t.Errorf("invalid forward accepted %.64q", s)
		}
	}
	i := paqetFixture("server")
	i.Options["forward"] = forwardFixture
	if validatePaqet(i) == nil {
		t.Fatal("server accepted forward")
	}
	i = paqetFixture("client")
	var rows []paqetForward
	for j := 0; j < 33; j++ {
		rows = append(rows, paqetForward{"tcp", 20000 + j, "localhost:80"})
		b, _ := json.Marshal(rows)
		i.Options["forward"] = string(b)
		if (validatePaqet(i) != nil) != (j == 32) {
			t.Fatalf("forward count %d", j+1)
		}
	}
	delete(i.Options, "forward")
	for _, field := range []string{"rcvwnd", "sndwnd"} {
		for _, value := range []string{"0", "32769", "x", "-1"} {
			i.Options[field] = value
			if validatePaqet(i) == nil {
				t.Fatalf("bad %s accepted", field)
			}
		}
		delete(i.Options, field)
	}
}

func TestPaqetForwardBindConflicts(t *testing.T) {
	tcp, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tcp.Close()
	udp, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer udp.Close()
	for proto, port := range map[string]int{"tcp": tcp.Addr().(*net.TCPAddr).Port, "udp": udp.LocalAddr().(*net.UDPAddr).Port} {
		i := paqetFixture("client")
		if port == i.Port {
			i.Port++
		}
		i.Options["forward"] = fmt.Sprintf(`[{"protocol":%q,"port":%d,"target":"localhost:80"}]`, proto, port)
		if err := checkPaqetBinds(i, Instance{}); err == nil {
			t.Errorf("occupied %s port", proto)
		}
		if err := checkPaqetBinds(i, i); err != nil {
			t.Errorf("running process's own %s port: %v", proto, err)
		}
	}
}

// Exercise the normal manager verification path without launching a process.
func TestPaqetForwardPersistence(t *testing.T) {
	root := t.TempDir()
	m, err := New(root)
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	releases := drivers["paqet"].Releases
	if len(releases) != 2 {
		t.Skip("requires a supported Paqet architecture")
	}
	for _, r := range releases {
		dir := m.bin("paqet", r.Version)
		if err = os.MkdirAll(dir, 0700); err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(dir, "core")
		if err = os.WriteFile(path, []byte("test stub"), 0600); err != nil {
			t.Fatal(err)
		}
		sum, err := digest(path)
		if err != nil {
			t.Fatal(err)
		}
		manifest, _ := json.Marshal(map[string]string{"archive": r.SHA256, "core": sum})
		if err = os.WriteFile(filepath.Join(dir, "manifest.json"), manifest, 0600); err != nil {
			t.Fatal(err)
		}
	}
	i := paqetFixture("client")
	i.Version = releases[0].Version
	i.Options["forward"] = forwardFixture
	i.Options["sndwnd"] = "128"
	if _, err = m.Action("create", i); err != nil {
		t.Fatal(err)
	}
	delete(i.Options, "forward")
	if m.instances[i.Name].Options["forward"] != forwardFixture {
		t.Fatal("request aliased saved options")
	}
	other := paqetFixture("client")
	other.Name = "second"
	other.Version = i.Version
	other.Port = 24001
	if err = m.validate(other); err == nil {
		t.Fatal("forward collided with SOCKS")
	}
	other.Port = 24002
	for _, port := range []int{i.Port, 24001} {
		other.Options["forward"] = fmt.Sprintf(`[{"protocol":"tcp","port":%d,"target":"localhost:80"}]`, port)
		if err = m.validate(other); err == nil {
			t.Fatal("port conflict accepted")
		}
	}
	oldUI := paqetFixture("client")
	oldUI.Version = i.Version
	oldUI.Options["key"] = ""
	if _, err = m.Action("edit", oldUI); err != nil {
		t.Fatal(err)
	}
	if oldUI.Options["key"] != "" {
		t.Fatal("edit populated key in caller's map")
	}
	if _, err = m.Action("switch", Instance{Name: i.Name, Version: releases[1].Version}); err != nil {
		t.Fatal(err)
	}
	if _, err = m.Action("rollback", Instance{Name: i.Name}); err != nil {
		t.Fatal(err)
	}
	restored, err := New(root)
	if err != nil {
		t.Fatal(err)
	}
	defer restored.Close()
	state := restored.Snapshot().Instances[0]
	if state.Version != i.Version || !state.Proxy || state.Options["forward"] != forwardFixture || state.Options["sndwnd"] != "128" || state.Options["key"] != "" || restored.instances[i.Name].Options["key"] != i.Options["key"] {
		t.Fatal("wrong settings after editing, switching, rollback or reload")
	}
	state.Options["forward"] = ""
	if _, err = restored.Action("edit", state.Instance); err != nil {
		t.Fatal(err)
	}
	if restored.instances[i.Name].Options["forward"] != "" {
		t.Fatal("explicit clear ignored")
	}
}

func TestPaqetForwardConnectionConflicts(t *testing.T) {
	m, err := New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	i := paqetFixture("client")
	i.Options["forward"] = forwardFixture
	m.instances[i.Name] = i
	cm, err := NewConnectionManager(m, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer cm.Close()
	cfg := ConnectionConfig{Enabled: true, Port: 24001, Interval: 60, Candidates: []string{i.Name}, Preferred: i.Name}
	if err = cm.Configure(cfg); err == nil || !strings.Contains(err.Error(), "port") {
		t.Fatalf("connection listener collided with existing forward: %v", err)
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	cm.state.Config = cfg
	if err := m.validateConnectionChange(i, false); err == nil {
		t.Fatal("forward collided with existing listener")
	}
}
