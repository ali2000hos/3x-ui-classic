package coremgr

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/bcrypt"
)

func TestArmanLauncher(t *testing.T) {
	m, err := New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	if _, _, _, _, err = m.startArmanLogin(ctx); err == nil {
		t.Fatal("uninstalled helper accepted")
	}
	fixtures := os.Getenv("ARMAN24")
	if fixtures == "" {
		t.Skip("requires pinned Arman fixture in isolated Linux Docker")
	}
	i := firefoxTestProfile()
	dnsTestInstall(t, m, filepath.Join(fixtures, i.Version), i)
	dir, client, base, cleanup, err := m.startArmanLogin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	if st, err := os.Stat(dir); err != nil || st.Mode().Perm() != 0700 {
		t.Fatal("unsafe dir")
	}
	if st, err := os.Stat(filepath.Join(dir, "logs")); err != nil || !st.Mode().IsRegular() || st.Size() != 0 {
		t.Fatal("Arman log written")
	}
	var cfg struct {
		Proxy     struct{ Listen, Username, Password string }
		Dashboard struct {
			Listen, Username string
			Hash             string `json:"password_hash"`
		}
		Network struct {
			Relay  bool `json:"api_relay_enabled"`
			Shared bool `json:"shared_relay_enabled"`
		}
	}
	data, err := os.ReadFile(filepath.Join(dir, "config.json"))
	if err != nil || json.Unmarshal(data, &cfg) != nil || cfg.Proxy.Username == "" || cfg.Proxy.Password == "" || cfg.Network.Shared || cfg.Network.Relay || cfg.Dashboard.Username == "" || "http://"+cfg.Dashboard.Listen != base {
		t.Fatal("unsafe account setup")
	}
	if _, err := bcrypt.Cost([]byte(cfg.Dashboard.Hash)); err != nil {
		t.Fatal("no bcrypt")
	}
	if c, err := net.DialTimeout("tcp", cfg.Proxy.Listen, time.Second); err == nil {
		c.Close()
		t.Fatal("proxy open before authentication")
	}
	for _, tc := range []struct {
		client *http.Client
		status int
	}{{http.DefaultClient, 401}, {client, 200}} {
		resp, err := tc.client.Get(base + "/api/status")
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != tc.status || resp.Request.Header.Get("X-Local-Token") != "" {
			t.Fatal("API guard failure", resp.StatusCode)
		}
	}
	resp, err := client.Post(base+"/api/signin/"+strings.Repeat("0", 24), "application/json", strings.NewReader(`{"value":"000000"}`))
	if err != nil {
		t.Fatal(err)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1024))
	resp.Body.Close()
	if err != nil || resp.StatusCode != http.StatusNotFound || !strings.Contains(string(body), "unknown sign-in") {
		t.Fatal("expired answer not rejected")
	}
	if _, err = client.Get(base + "/api/settings"); err == nil {
		t.Fatal("unrelated dashboard API accepted")
	}
	if _, err = client.Get("http://127.0.0.1:8080/api/status"); err == nil {
		t.Fatal("foreign origin accepted")
	}
	cancel()
	cleanup()
	if _, err := os.Stat(dir); !os.IsNotExist(err) {
		t.Fatal("workspace not removed")
	}
}

func TestArmanLauncherRejectsForeignPeer(t *testing.T) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	addr := ln.Addr().String()
	client := armanLoginClient(t.Context(), -1, addr, "fixture")
	done := make(chan error, 1)
	go func() { _, err := client.Get("http://" + addr + "/api/status"); done <- err }()
	c, err := ln.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetReadDeadline(time.Now().Add(2 * time.Second))
	if n, _ := c.Read(make([]byte, 1)); n != 0 {
		t.Fatal("wrote to foreign peer")
	}
	if <-done == nil {
		t.Fatal("unverified peer accepted")
	}
}
