package coremgr

import (
	"crypto/rand"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"
)

func gostTestPort(t *testing.T) int {
	t.Helper()
	l, e := net.Listen("tcp", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	defer l.Close()
	return l.Addr().(*net.TCPAddr).Port
}

func TestGostGuardrails(t *testing.T) {
	i := Instance{Kind: "gost", Name: "example", Port: 15450, Options: map[string]string{"mode": "tcp", "targets": "example.net:443,[::1]:8080", "upload": "64", "rate": "10", "connections": "2", "metricsPort": "15452"}}
	cfg, err := gostConfig(i, false)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(cfg)
	if !strings.Contains(string(b), "$ 64KiB 0KiB") || cfg["api"] != nil {
		t.Fatal(string(b))
	}
	for k, v := range map[string]string{"mode": "http", "api": "true", "targets": "127.0.0.1:15450", "upload": "-1", "download": "0", "rate": "1 1", "connections": "1000001", "bind": "0.0.0.0", "peer": "example.net:99", "allow": "0.0.0.0/0", "host": "test.example", "metricsPort": "15450", "strategy": "other"} {
		bad := i
		bad.Options = maps.Clone(i.Options)
		bad.Options[k] = v
		if validateGost(bad) == nil {
			t.Error("accepted", k, v)
		}
	}
	for _, targets := range []string{"foo.test:443,FOO.test.:443", "[::1]:90,[0::1]:90", "localhost.:15450", "127.0.0.1:15452"} {
		i.Options["targets"] = targets
		if validateGost(i) == nil {
			t.Error("accepted duplicate or conflicting target", targets)
		}
	}
	i.Options["targets"] = "localhost:8080"
	i.Options["mode"] = "udp"
	if validateGost(i) == nil {
		t.Error("accepted unsupported UDP connection cap")
	}
	i.Options = map[string]string{"mode": "socks5"}
	m, err := New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	if !m.IsProxy(i) {
		t.Error("missing SOCKS5 proxy")
	}
	i.Options["username"] = "test"
	i.Options["password"] = rand.Text()
	if m.IsProxy(i) {
		t.Error("authenticated SOCKS5 cannot be a phase 13 proxy")
	}
	i.Options["mode"] = "rtcp"
	i.Options["targets"] = "localhost:8080"
	i.Options["peer"] = "peer.example:1080"
	cfg, err = gostConfig(i, true)
	if err != nil {
		t.Fatal(err)
	}
	b, _ = json.Marshal(cfg)
	if strings.Contains(string(b), i.Options["password"]) || !strings.Contains(string(b), `"secure":true`) {
		t.Fatal("unsafe peer configuration")
	}
	changed := i
	changed.Options = maps.Clone(i.Options)
	changed.Options["password"] = ""
	changed.Options["peer"] = "elsewhere.test:1080"
	if retainGostPassword(changed, i) == nil || validateGost(changed) == nil {
		t.Error("accepted peer change")
	}
	if len(drivers["gost"].Releases) == 0 {
		t.Skip("unsupported platform")
	}
	i.Version = "v3.3.3"
	if _, err = m.Action("create", i); err == nil || !strings.Contains(err.Error(), "confirm") {
		t.Fatal(err)
	}
	if preview, err := m.GostPreview(i); err != nil || strings.Contains(preview, i.Options["password"]) {
		t.Fatal("preview", err)
	}
}

func gostLaunchTest(t *testing.T, bin string, args ...string) {
	t.Helper()
	cmd := exec.Command(bin, args...)
	cmd.Dir = t.TempDir()
	cmd.Env = []string{"HOME=" + cmd.Dir}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cmd.Process.Kill(); cmd.Wait() })
}

func gostInstallTest(t *testing.T, m *Manager, release Release) string {
	t.Helper()
	root := os.Getenv("GOST22")
	if root == "" {
		t.Skip("set GOST22 to run real transfer checks")
	}
	dir := m.bin("gost", release.Version)
	if e := os.MkdirAll(dir, 0700); e != nil {
		t.Fatal(e)
	}
	f, e := os.Open(filepath.Join(root, strings.TrimPrefix(release.Version, "v"), filepath.Base(release.URL)))
	if e != nil {
		t.Fatal(e)
	}
	e = extract(f, dir, release)
	f.Close()
	if e != nil {
		t.Fatal(e)
	}
	return filepath.Join(dir, "core")
}

// GOST22 holds the official release tarballs in <version>/ directories.
// Run on an isolated loopback-only Docker network.
func TestGostTransfer(t *testing.T) {
	root := os.Getenv("GOST22")
	if root == "" {
		t.Skip("set GOST22 to run real transfer checks")
	}
	m, err := New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	releases := gostReleases(runtime.GOOS, runtime.GOARCH)
	if len(releases) != 2 {
		t.Fatal("expected supported platform with two GOST builds")
	}
	for _, release := range releases {
		bin := gostInstallTest(t, m, release)
		for _, mode := range []string{"tcp", "udp", "rtcp", "rudp", "reverse", "socks5"} {
			t.Run(release.Version+"/"+mode, func(t *testing.T) { gostTestTransfer(t, bin, mode, false) })
		}
	}
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "passed") }))
	defer s.Close()
	i := Instance{Kind: "gost", Name: "managed", Version: releases[0].Version, Port: gostTestPort(t), Options: map[string]string{"mode": "tcp", "targets": s.Listener.Addr().String(), "metricsPort": strconv.Itoa(gostTestPort(t)), "connections": "1"}}
	apply := func(action string) {
		t.Helper()
		if _, e := m.ConfirmedAction(action, i, true); e != nil {
			t.Fatal(action, e)
		}
	}
	apply("create")
	apply("start")
	i.Version = releases[1].Version
	apply("switch")
	apply("rollback")
	i.Version = releases[0].Version
	if m.instances[i.Name].Version != i.Version || !m.jobs[i.Name].alive() {
		t.Fatal("rollback failed")
	}

	client := http.Client{Timeout: time.Second, Transport: &http.Transport{DisableKeepAlives: true}}
	request := func() bool {
		res, e := client.Get("http://" + addr(i))
		if e != nil {
			return false
		}
		defer res.Body.Close()
		b, _ := io.ReadAll(res.Body)
		return string(b) == "passed"
	}
	if !request() {
		t.Fatal("transfer after rollback")
	}
	stats := m.GostStats(t.Context())
	if len(stats) != 1 || !stats[0].Available || stats[0].Input == 0 || stats[0].Output == 0 || stats[0].Requests == 0 {
		t.Fatal("query transfer metrics", stats)
	}
	r, e := client.Get("http://127.0.0.1:" + i.Options["metricsPort"] + "/metrics")
	if e != nil {
		t.Fatal(e)
	}
	r.Body.Close()
	if r.StatusCode != http.StatusUnauthorized {
		t.Fatal("metrics without credentials", r.StatusCode)
	}

	held, err := net.DialTimeout("tcp", addr(i), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer held.Close()
	io.WriteString(held, "GET / HTTP/1.1\r\n")
	time.Sleep(100 * time.Millisecond)
	if request() {
		t.Fatal("second simultaneous connection admitted")
	}
	held.Close()
	time.Sleep(100 * time.Millisecond)
	if !request() {
		t.Fatal("connection slot not reclaimed")
	}
	delete(i.Options, "connections")
	i.Options["rate"] = "1"
	apply("edit")
	// GOST initializes the service token bucket with rate+1 tokens.
	if first, second := request(), request(); !first || !second || request() {
		t.Fatal("expected a burst of two before rate limiting")
	}
	time.Sleep(1100 * time.Millisecond)
	if !request() {
		t.Fatal("rate limiting failed to recover")
	}

	// Force a real configuration rejection after the old process has stopped.
	d := drivers["gost"]
	defer func() { drivers["gost"] = d }()
	fault := d
	fault.Prepare = func(x Instance, dir, bin string) (Launch, error) {
		spec, err := d.Prepare(x, dir, bin)
		if x.Options["rate"] == "2" {
			spec.Args = []string{"-C", filepath.Join(dir, "missing.json")}
		}
		return spec, err
	}
	drivers["gost"] = fault
	i.Options["rate"] = "2"
	if _, e := m.ConfirmedAction("edit", i, true); e == nil || m.instances[i.Name].Options["rate"] != "1" {
		t.Fatal("failed edit not restored", e)
	}
	time.Sleep(300 * time.Millisecond)
	if !request() {
		t.Fatal("no transfer after failed live edit")
	}
	apply("stop")
	apply("delete")

	i.Port = gostTestPort(t)
	i.Options = map[string]string{"mode": "socks5"}
	apply("create")
	apply("start")
	c, err := NewConnectionManager(m, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	cfg := ConnectionConfig{Enabled: true, Port: gostTestPort(t), Interval: 60, Candidates: []string{i.Name}, Preferred: i.Name}
	if err := c.Configure(cfg); err != nil {
		t.Fatal(err)
	}
	via := &http.Client{Timeout: 2 * time.Second, Transport: &http.Transport{DisableKeepAlives: true, Proxy: http.ProxyURL(&url.URL{Scheme: "socks5", Host: addr(Instance{Port: cfg.Port})})}}
	resp, err := via.Get(s.URL)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if b, err := io.ReadAll(resp.Body); err != nil || string(b) != "passed" {
		t.Fatal("phase 13 relay failed", err)
	}
	i.Options["username"] = "member"
	i.Options["password"] = rand.Text()
	if _, err := m.ConfirmedAction("edit", i, true); err == nil {
		t.Fatal("allowed breaking active route")
	}
}

func gostTestTransfer(t *testing.T, bin, mode string, live bool) {
	opt := map[string]string{"mode": mode}
	i := Instance{Name: "test", Kind: "gost", Port: gostTestPort(t), Options: opt}
	if gostRemote(mode) {
		opt["peer"] = "127.0.0.1:" + strconv.Itoa(gostTestPort(t))
		opt["username"] = "peer"
		opt["password"] = rand.Text()
		peer := fmt.Sprintf(`{"services":[{"name":"peer","addr":%q,"listener":{"type":"tcp"},"handler":{"type":"socks5","auth":{"username":"peer","password":%q},"metadata":{"bind":true,"udp":true}}}]}`, opt["peer"], opt["password"])
		path, err := dnsPrivateFile(t.TempDir(), "peer.json", []byte(peer))
		if err != nil {
			t.Fatal(err)
		}
		gostLaunchTest(t, bin, "-C", path)
		for n := 0; n < 100; n++ {
			if c, e := net.DialTimeout("tcp", opt["peer"], time.Second); e == nil {
				c.Close()
				break
			}
			time.Sleep(20 * time.Millisecond)
		}
	} else {
		opt["allow"] = "127.0.0.1/32"
	}
	if mode == "reverse" {
		opt["host"] = "app.example"
	}
	udp := mode == "udp" || mode == "rudp"
	endpoint := func(body string) string {
		if udp {
			s, e := net.ListenPacket("udp", "127.0.0.1:0")
			if e != nil {
				t.Fatal(e)
			}
			t.Cleanup(func() { s.Close() })
			go func() {
				var b [64]byte
				for {
					n, a, e := s.ReadFrom(b[:])
					if e != nil {
						return
					}
					if string(b[:n]) == "ping" {
						s.WriteTo([]byte(body), a)
					}
				}
			}()
			return s.LocalAddr().String()
		}
		s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, body) }))
		t.Cleanup(s.Close)
		return s.Listener.Addr().String()
	}
	a := endpoint("one")
	client := http.Client{Timeout: time.Second, Transport: &http.Transport{DisableKeepAlives: true}}
	target := addr(i)
	if mode == "socks5" {
		client.Transport.(*http.Transport).Proxy = http.ProxyURL(&url.URL{Scheme: "socks5", Host: target})
		target = a
	} else {
		opt["targets"] = a + "," + endpoint("two")
	}
	dir := t.TempDir()
	if live {
		opt["liveTargets"] = "on"
	}
	launch, err := prepareGost(i, dir, "")
	if err != nil {
		t.Fatal(err)
	}
	gostLaunchTest(t, bin, launch.Args...)
	request := func(host string) string {
		if udp {
			c, e := net.Dial("udp", target)
			if e != nil {
				return ""
			}
			defer c.Close()
			c.SetDeadline(time.Now().Add(300 * time.Millisecond))
			c.Write([]byte("ping"))
			var b [16]byte
			n, _ := c.Read(b[:])
			return string(b[:n])
		}
		req, _ := http.NewRequest("GET", "http://"+target+"/", nil)
		req.Host = host
		resp, e := client.Do(req)
		if e != nil {
			return ""
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return string(b)
	}
	seen := map[string]bool{}
	for end := time.Now().Add(5 * time.Second); time.Now().Before(end); {
		body := request("app.example")
		seen[body] = true
		if seen["one"] && (seen["two"] || mode == "socks5") {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if !seen["one"] || mode != "socks5" && !seen["two"] {
		t.Fatalf("missing responses: %v", seen)
	}
	if live {
		opt["targets"] = endpoint("three")
		cfg, err := gostConfig(i, false)
		if err != nil {
			t.Fatal(err)
		}
		if err = prepareGostLive(i, dir, cfg); err != nil {
			t.Fatal(err)
		}
		for end := time.Now().Add(4 * time.Second); request("app.example") != "three"; {
			if time.Now().After(end) {
				t.Fatal("destination change was not loaded")
			}
			time.Sleep(100 * time.Millisecond)
		}
	}
	if mode == "reverse" {
		if b := request("wrong.example"); b == "one" || b == "two" || b == "three" {
			t.Error("wrong host admitted")
		}
	}
	if mode == "tcp" || mode == "udp" {
		d := net.Dialer{Timeout: time.Second, LocalAddr: &net.TCPAddr{IP: net.IPv4(127, 0, 0, 2)}}
		data := "GET / HTTP/1.0\r\n\r\n"
		if udp {
			d.LocalAddr = &net.UDPAddr{IP: net.IPv4(127, 0, 0, 2)}
			data = "ping"
		}
		c, err := d.Dial(mode, target)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		c.SetDeadline(time.Now().Add(400 * time.Millisecond))
		c.Write([]byte(data))
		var buf [128]byte
		if n, _ := c.Read(buf[:]); n > 0 {
			t.Fatal("source outside ACL admitted")
		}
	}
}
