package service

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mhsanaei/3x-ui/v2/xray"
)

func TestOutboundMeasurements(t *testing.T) {
	t.Setenv("XUI_BLOCK_PRIVATE_EGRESS", "false")
	var uploads atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/upload":
			n, _ := io.Copy(io.Discard, r.Body)
			if r.Method != "POST" || n != probeBytes {
				t.Errorf("wrong upload: %s %d", r.Method, n)
			}
			uploads.Add(1)
		case "/redirect":
			http.Redirect(w, r, "/upload", http.StatusTemporaryRedirect)
		case "/auth":
			w.WriteHeader(401)
		case "/limit":
			w.Header().Set("Retry-After", "45")
			w.WriteHeader(429)
		case "/short":
			w.Header().Set("Content-Length", "10")
			io.WriteString(w, "partial")
		case "/empty":
			w.WriteHeader(204)
		default:
			time.Sleep(8 * time.Millisecond)
			io.WriteString(w, strings.Repeat("x", probeBytes+1))
		}
	}))
	defer srv.Close()
	tr := &http.Transport{}
	defer tr.CloseIdleConnections()
	probe := func(path, mode string) *TestOutboundResult {
		return measureOutbound(t.Context(), tr, srv.URL+path, mode)
	}
	if r := probe("/upload", "upload"); !r.Success || r.Bytes != probeBytes {
		t.Fatal(r)
	}
	if r := probe("/redirect", "upload"); r.Success || uploads.Load() != 1 {
		t.Fatal(r)
	}
	if r := probe("/download", "download"); !r.Success || !r.Capped || r.Bytes != probeBytes || r.FirstByteMS < 5 || r.FirstByteMS > r.ElapsedMS {
		t.Fatal(r)
	}
	if r := probe("/short", "download"); r.Category != "receive" || r.Bytes != 7 {
		t.Fatal(r)
	}
	if r := probe("/limit", "full"); r.Category != "rate_limit" || r.RetryAfter != 45 {
		t.Fatal(r)
	}
	if r := probe("/auth?secret=hidden", "full"); r.Category != "auth" || strings.Contains(r.Error, "hidden") {
		t.Fatal(r)
	}
	if r := probe("/empty", "full"); !r.Success || r.StatusCode != 204 {
		t.Fatal(r)
	}
	if r := probe("/empty", "download"); r.Success {
		t.Fatal(r)
	}
	if probeCause(&net.DNSError{Err: "no such host"}, "tcp") != "dns" || probeCause(context.DeadlineExceeded, "tcp") != "timeout" {
		t.Fatal("wrong error class")
	}
	tlsServer := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer tlsServer.Close()
	if r := measureOutbound(t.Context(), tr, tlsServer.URL, "download"); r.Category != "certificate" {
		t.Fatal(r)
	}
	t.Setenv("XUI_BLOCK_PRIVATE_EGRESS", "true")
	if r := probe("/upload", "upload"); r.Category != "policy" || uploads.Load() != 1 {
		t.Fatal(r)
	}
}

func TestOutboundProbeCancel(t *testing.T) {
	t.Setenv("XUI_BLOCK_PRIVATE_EGRESS", "false")
	ctx, cancel := context.WithCancel(t.Context())
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		cancel()
		<-r.Context().Done()
	}))
	defer srv.Close()
	if r := measureOutbound(ctx, &http.Transport{}, srv.URL, "download"); r.Category != "cancelled" {
		t.Fatal(r)
	}
	if r := (&OutboundService{}).ProbeOutbound(ctx, "{}", "", "", "tcp"); r.Category != "cancelled" {
		t.Fatal(r)
	}
}

type probeCounter struct{ n *atomic.Int64 }

func (w probeCounter) Write(p []byte) (int, error) { w.n.Add(int64(len(p))); return len(p), nil }

// Two instrumented TCP relays prove that the configured Split XHTTP
// legs carry different traffic. Requires only a local Xray executable.
func TestOutboundProbeSplitXHTTP(t *testing.T) {
	binary := os.Getenv("POLICY_XRAY_BINARY")
	if binary == "" {
		t.Skip("set POLICY_XRAY_BINARY to a verified executable")
	}
	t.Setenv("XUI_BLOCK_PRIVATE_EGRESS", "false")
	dir := t.TempDir()
	t.Setenv("XUI_BIN_FOLDER", dir)
	if err := os.Symlink(binary, filepath.Join(dir, xray.GetBinaryName())); err != nil {
		t.Fatal(err)
	}
	port, err := findAvailablePort()
	if err != nil {
		t.Fatal(err)
	}
	const id = "04085144-9277-44b9-9b1d-901612345678"
	server := fmt.Sprintf(`{"inbounds":[{"listen":"127.0.0.1","port":%d,"protocol":"vless","settings":{"clients":[{"id":"%s"}],"decryption":"none"},"streamSettings":{"network":"xhttp","xhttpSettings":{"path":"/split","mode":"packet-up"}}}],"outbounds":[{"protocol":"freedom","settings":{"firewall":[{"action":"allow","ip":["127.0.0.1/32"]},{"action":"block"}]}}]}`, port, id)
	cmd := exec.CommandContext(t.Context(), binary, "run", "-c", "stdin:")
	cmd.Stdin = strings.NewReader(server)
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { cmd.Process.Kill(); cmd.Wait() }()
	if err := waitForPort(t.Context(), port, 3*time.Second); err != nil {
		t.Fatal(err)
	}
	var up, down, received atomic.Int64
	leg := func(upload bool) int {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { ln.Close() })
		go func() {
			for {
				conn, err := ln.Accept()
				if err != nil {
					return
				}
				peer, err := net.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", port))
				if err != nil {
					conn.Close()
					return
				}
				go func() {
					defer peer.Close()
					var dst io.Writer = peer
					if upload {
						dst = io.MultiWriter(peer, probeCounter{&up})
					}
					io.Copy(dst, conn)
				}()
				go func() {
					defer conn.Close()
					var dst io.Writer = conn
					if !upload {
						dst = io.MultiWriter(conn, probeCounter{&down})
					}
					io.Copy(dst, peer)
				}()
			}
		}()
		return ln.Addr().(*net.TCPAddr).Port
	}
	outbound := fmt.Sprintf(`{"tag":"split","protocol":"vless","settings":{"vnext":[{"address":"127.0.0.1","port":%d,"users":[{"id":"%s","encryption":"none"}]}]},"streamSettings":{"network":"xhttp","xhttpSettings":{"path":"/split","mode":"packet-up","downloadSettings":{"address":"127.0.0.1","port":%d,"network":"xhttp","xhttpSettings":{"path":"/split","mode":"packet-up"}}}}}`, leg(true), id, leg(false))
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// The temporary core must survive GC until the transfer has completed.
		runtime.GC()
		if r.Method == "POST" {
			n, _ := io.Copy(io.Discard, r.Body)
			received.Add(n)
			return
		}
		io.WriteString(w, strings.Repeat("d", probeBytes))
	}))
	defer origin.Close()
	for _, mode := range []string{"download", "upload"} {
		beforeUp, beforeDown := up.Load(), down.Load()
		r := (&OutboundService{}).ProbeOutbound(t.Context(), outbound, origin.URL, "", mode)
		if !r.Success || !r.Split || r.Bytes != probeBytes || up.Load() <= beforeUp || down.Load() <= beforeDown ||
			mode == "download" && down.Load()-beforeDown < probeBytes || mode == "upload" && up.Load()-beforeUp < probeBytes {
			t.Fatalf("%s %+v, POST=%d GET=%d", mode, r, up.Load(), down.Load())
		}
	}
	if received.Load() != probeBytes {
		t.Fatal(received.Load())
	}
	if entries, err := filepath.Glob(filepath.Join(dir, "xray_test_*.json")); err != nil || len(entries) > 0 {
		t.Fatal("temporary outbound configuration left behind")
	}
}

func TestOutboundProbeRejectsFallback(t *testing.T) {
	for _, probe := range []struct{ url, all, mode string }{
		{"", "", "upload"},
		{"https://unit.invalid", `[{"tag":"other"}]`, "download"},
		{"https://unit.invalid", `[{"tag":"same"},{"tag":"same"}]`, "full"},
	} {
		r := (&OutboundService{}).ProbeOutbound(t.Context(), `{"tag":"same","protocol":"freedom"}`, probe.url, probe.all, probe.mode)
		if r.Category != "config" {
			t.Fatal(probe, r)
		}
	}
}
