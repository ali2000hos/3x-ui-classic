package coremgr

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/crypto/bcrypt"
)

// Check the accepted socket, not just the listener. A port can be reclaimed
// after Arman exits. No HTTP bytes may be sent before the peer is identified.
func armanPeer(pid int, c net.Conn) bool {
	f, err := os.Open("/proc/net/tcp")
	if err != nil {
		return false
	}
	defer f.Close()
	server := fmt.Sprintf("0100007F:%04X", c.RemoteAddr().(*net.TCPAddr).Port)
	client := fmt.Sprintf("0100007F:%04X", c.LocalAddr().(*net.TCPAddr).Port)
	lines := bufio.NewScanner(f)
	for lines.Scan() {
		parts := strings.Fields(lines.Text())
		if len(parts) < 10 || parts[1] != server || parts[2] != client || parts[3] != "01" || parts[9] == "0" {
			continue
		}
		path := fmt.Sprintf("/proc/%d/fd", pid)
		entries, err := os.ReadDir(path)
		if err != nil {
			return false
		}
		want := "socket:[" + parts[9] + "]"
		for _, e := range entries {
			if link, err := os.Readlink(filepath.Join(path, e.Name())); err == nil && link == want {
				return true
			}
		}
		return false
	}
	return false
}

type armanLoginTransport struct {
	address, token string
	http.Transport
}

func (t *armanLoginTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	id, answer := strings.CutPrefix(req.URL.Path, "/api/signin/")
	allowed := req.URL.Path == "/api/status" || req.URL.Path == "/api/signin" || answer && armanID.MatchString(id)
	if !allowed || req.URL.Scheme != "http" || req.URL.Host != t.address || req.Host != t.address || req.URL.User != nil || req.URL.Opaque != "" || req.URL.RawPath != "" || req.URL.RawQuery != "" {
		return nil, errors.New("invalid Arman dashboard request")
	}
	r := req.Clone(req.Context())
	r.Header.Set("X-Local-Token", t.token)
	resp, err := t.Transport.RoundTrip(r)
	if resp != nil {
		resp.Request = req
	}
	return resp, err
}

func armanLoginClient(ctx context.Context, pid int, address, token string) *http.Client {
	t := &armanLoginTransport{address: address, token: token}
	t.DisableKeepAlives = true
	t.DialContext = func(dialCtx context.Context, _, _ string) (net.Conn, error) {
		c, err := (&net.Dialer{Timeout: time.Second}).DialContext(dialCtx, "tcp4", address)
		if err != nil {
			return nil, err
		}
		// The server may not yet have accepted the connection when Dial returns.
		until := time.Now().Add(500 * time.Millisecond)
		for time.Now().Before(until) && ctx.Err() == nil && dialCtx.Err() == nil {
			if armanPeer(pid, c) && ctx.Err() == nil {
				return c, nil
			}
			time.Sleep(10 * time.Millisecond)
		}
		c.Close()
		return nil, errors.New("unverified Arman dashboard")
	}
	return &http.Client{Transport: t, Timeout: 30 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}

func (m *Manager) startArmanLogin(ctx context.Context) (string, *http.Client, string, func(), error) {
	const version = "v1.0.24"
	r, err := find("firefox", version)
	bin := m.bin("firefox", version)
	if err != nil || verify(bin, r) != nil {
		return "", nil, "", nil, errors.New("install verified Firefox VPN v1.0.24 for sign-in")
	}
	dir, err := m.workspace("arman-login-")
	if err != nil {
		return "", nil, "", nil, errors.New("private Firefox workspace unavailable")
	}
	failed := func() (string, *http.Client, string, func(), error) {
		os.RemoveAll(dir)
		return "", nil, "", nil, errors.New("Firefox sign-in helper unavailable")
	}
	dashboard, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return failed()
	}
	address := dashboard.Addr().String()
	proxy, err := net.Listen("tcp4", "127.0.0.1:0")
	dashboard.Close()
	if err != nil {
		return failed()
	}
	proxyAddress := proxy.Addr().String()
	proxy.Close()
	hash, err := bcrypt.GenerateFromPassword([]byte(rand.Text()), bcrypt.DefaultCost)
	if err != nil {
		return failed()
	}
	data, err := json.Marshal(map[string]any{
		"version":   2,
		"dashboard": map[string]any{"enabled": true, "listen": address, "username": rand.Text(), "password_hash": string(hash)},
		"proxy":     map[string]string{"listen": proxyAddress, "username": rand.Text(), "password": rand.Text()},
		"network":   map[string]bool{"api_relay_enabled": false, "shared_relay_enabled": false},
	})
	// Pinned Arman always tries to create a daily log under logs/.
	if err != nil || os.WriteFile(filepath.Join(dir, "logs"), nil, 0600) != nil || os.WriteFile(filepath.Join(dir, "config.json"), data, 0600) != nil {
		return failed()
	}
	life, cancel := context.WithTimeout(ctx, 5*time.Minute)
	cmd := exec.CommandContext(life, filepath.Join(bin, "core"), "-app", "-data-dir", dir)
	cmd.Dir = dir
	cmd.Env = []string{"HOME=" + dir, "TMPDIR=" + dir, "LANG=C"}
	isolate(cmd)
	if err = cmd.Start(); err != nil {
		cancel()
		return failed()
	}
	done := make(chan struct{})
	go func() {
		cmd.Wait()
		cancel()
		os.RemoveAll(dir)
		close(done)
	}()
	cleanup := func() { cancel(); <-done }
	startup, stop := context.WithTimeout(life, 6*time.Second)
	defer stop()
	tick := time.NewTicker(30 * time.Millisecond)
	defer tick.Stop()
	base := "http://" + address
	for {
		select {
		case <-startup.Done():
			cleanup()
			return "", nil, "", nil, errors.New("Firefox sign-in helper did not start")
		case <-tick.C:
			raw, err := os.ReadFile(filepath.Join(dir, "local-api.token"))
			if err != nil || len(raw) != 64 {
				continue
			}
			if _, err := hex.DecodeString(string(raw)); err != nil {
				continue
			}
			client := armanLoginClient(life, cmd.Process.Pid, address, string(raw))
			req, _ := http.NewRequestWithContext(startup, http.MethodGet, base+"/api/status", nil)
			resp, err := client.Do(req)
			if err == nil {
				resp.Body.Close()
				if resp.StatusCode == http.StatusOK && life.Err() == nil {
					return dir, client, base, cleanup, nil
				}
			}
			cleanup()
			return "", nil, "", nil, errors.New("Firefox sign-in dashboard could not be verified")
		}
	}
}
