package xray

import (
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/mhsanaei/3x-ui/v2/logger"
	"github.com/op/go-logging"
)

// Drives a real core: XRAY_E2E_BIN=/path/to/xray go test ./xray/ -run LiveE2E
func TestApplyLiveE2E(t *testing.T) {
	binary := os.Getenv("XRAY_E2E_BIN")
	if binary == "" {
		t.Skip("XRAY_E2E_BIN is not set")
	}
	site := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { io.WriteString(w, "ok") }))
	defer site.Close()

	const direct = `{"tag":"direct","protocol":"freedom","settings":{"finalRules":[{"action":"allow","ip":["127.0.0.1"]}]}}`
	const apiRule = `{"type":"field","inboundTag":["api"],"outboundTag":"api"}`
	load := func(extraOutbound, extraRule string) *Config {
		text := `{"log":{"loglevel":"warning"},"api":{"tag":"api","services":["HandlerService","RoutingService"]},
		"inbounds":[{"tag":"api","listen":"127.0.0.1","port":47811,"protocol":"tunnel","settings":{"address":"127.0.0.1"}},
		{"tag":"in","listen":"127.0.0.1","port":47812,"protocol":"http","settings":{}}],
		"outbounds":[` + direct + extraOutbound + `],"routing":{"rules":[` + apiRule + extraRule + `]}}`
		c := &Config{}
		if err := json.Unmarshal([]byte(text), c); err != nil {
			t.Fatal(err)
		}
		return c
	}

	running := load("", "")
	file := filepath.Join(t.TempDir(), "config.json")
	data, _ := json.Marshal(running)
	if err := os.WriteFile(file, data, 0o600); err != nil {
		t.Fatal(err)
	}
	core := exec.Command(binary, "run", "-c", file)
	core.Stdout, core.Stderr = os.Stderr, os.Stderr
	if err := core.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { core.Process.Kill(); core.Wait() }()
	for i := 0; ; i++ {
		conn, err := net.Dial("tcp", "127.0.0.1:47811")
		if err == nil {
			conn.Close()
			break
		}
		if i > 100 {
			t.Fatal(err)
		}
		time.Sleep(50 * time.Millisecond)
	}

	proxy, _ := url.Parse("http://127.0.0.1:47812")
	passes := func() bool {
		client := &http.Client{Timeout: 3 * time.Second, Transport: &http.Transport{Proxy: http.ProxyURL(proxy), DisableKeepAlives: true}}
		response, err := client.Get(site.URL)
		if err != nil {
			return false
		}
		defer response.Body.Close()
		body, _ := io.ReadAll(response.Body)
		return string(body) == "ok"
	}
	api := XrayAPI{}
	if err := api.Init(47811); err != nil {
		t.Fatal(err)
	}
	defer api.Close()
	apply := func(wanted *Config, want bool) {
		change, err := PlanLiveChange(running, wanted)
		if err != nil {
			t.Fatal(err)
		}
		send, err := api.PrepareLive(change)
		if err == nil {
			err = send()
		}
		if err != nil {
			t.Fatal(err)
		}
		running = wanted
		if passes() != want {
			t.Fatalf("after %+v: request passed=%v", change, !want)
		}
	}

	if !passes() {
		t.Fatal("no traffic before any change")
	}
	rule := `,{"type":"field","inboundTag":["in"],"outboundTag":"x"}`
	apply(load(`,{"tag":"x","protocol":"blackhole"}`, rule), false) // added outbound and rule
	apply(load(`,`+direct[:7]+`"x"`+direct[15:], rule), true)       // replaced outbound
	apply(load("", ""), true)                                       // removed both
}

// A killed core leaves its socket and lock behind; the next one must still start and answer.
func TestAPISocketLiveE2E(t *testing.T) {
	binary := os.Getenv("XRAY_E2E_BIN")
	if binary == "" {
		t.Skip("XRAY_E2E_BIN is not set")
	}
	logger.InitLogger(logging.CRITICAL)
	dir := t.TempDir()
	t.Setenv("XUI_BIN_FOLDER", dir)
	t.Setenv("XUI_LOG_FOLDER", dir)
	if err := os.Symlink(binary, filepath.Join(dir, GetBinaryName())); err != nil {
		t.Fatal(err)
	}
	defer resetAPIConn(0, "")
	socket := filepath.Join(dir, "api", "xray.sock")
	for round := range 3 {
		c := &Config{}
		if err := json.Unmarshal([]byte(`{"api":{"tag":"api","services":["StatsService"]},"stats":{},
			"inbounds":[{"tag":"api","listen":"127.0.0.1","port":47813,"protocol":"tunnel","settings":{"address":"127.0.0.1"}}],
			"outbounds":[{"protocol":"freedom"}],"routing":{"rules":[{"type":"field","inboundTag":["api"],"outboundTag":"api"}]}}`), c); err != nil {
			t.Fatal(err)
		}
		c.MoveAPIToSocket()
		p := NewProcess(c)
		if err := p.Start(); err != nil {
			t.Fatal(round, err)
		}
		api := XrayAPI{}
		for i := 0; ; i++ {
			err := api.Init(p.GetAPIPort())
			if err == nil {
				_, _, err = api.GetTraffic(false)
			}
			api.Close()
			if err == nil {
				break
			}
			if i > 100 {
				t.Fatal(round, err)
			}
			time.Sleep(50 * time.Millisecond)
		}
		if conn, err := net.Dial("tcp", "127.0.0.1:47813"); err == nil {
			conn.Close()
			t.Fatal("the API still listens on TCP")
		}
		if info, err := os.Stat(socket); err != nil || info.Mode().Perm() != 0o600 {
			t.Fatal(info, err)
		}
		p.cmd.Process.Kill()
		for i := 0; p.IsRunning() && i < 100; i++ {
			time.Sleep(20 * time.Millisecond)
		}
		if _, err := os.Lstat(socket); err != nil {
			t.Fatal("a killed core was expected to leave its socket:", err)
		}
	}
}
