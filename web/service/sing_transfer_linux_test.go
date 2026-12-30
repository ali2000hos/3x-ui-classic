package service

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"golang.org/x/net/proxy"
)

func TestSingConcurrentRevocation(t *testing.T) {
	sb, x := os.Getenv("SING_BOX_BINARY"), os.Getenv("XRAY_SUB_TEST_BINARY")
	if sb == "" || x == "" {
		t.Skip("requires sing-box and Xray binaries")
	}
	ready := func(port int) {
		deadline := time.Now().Add(8 * time.Second)
		for time.Now().Before(deadline) {
			c, e := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", port), 200*time.Millisecond)
			if e == nil {
				c.Close()
				return
			}
			time.Sleep(50 * time.Millisecond)
		}
		t.Fatalf("no readiness at %d", port)
	}
	start := func(bin, raw string) *exec.Cmd {
		file := filepath.Join(t.TempDir(), "config.json")
		if err := os.WriteFile(file, []byte(raw), 0600); err != nil {
			t.Fatal(err)
		}
		cmd := exec.Command(bin, "run", "-c", file)

		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			if cmd.ProcessState == nil {
				cmd.Process.Kill()
				cmd.Wait()
			}
		})
		return cmd
	}
	echo, e := net.Listen("tcp", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	defer echo.Close()
	go func() {
		for {
			c, err := echo.Accept()
			if err != nil {
				return
			}
			go func() { defer c.Close(); io.Copy(c, c) }()
		}
	}()
	connect := func(port int) (net.Conn, error) {
		d, e := proxy.SOCKS5("tcp", fmt.Sprintf("127.0.0.1:%d", port), nil, proxy.Direct)
		if e != nil {
			return nil, e
		}
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		return d.(proxy.ContextDialer).DialContext(ctx, "tcp", echo.Addr().String())
	}
	payload := make([]byte, 262144)
	rand.Read(payload)
	transfer := func(c net.Conn, n int) error {
		c.SetDeadline(time.Now().Add(4 * time.Second))
		if _, e := c.Write(payload[:n]); e != nil {
			return e
		}
		b := make([]byte, n)
		if _, e := io.ReadFull(c, b); e != nil {
			return e
		}
		if !bytes.Equal(b, payload[:n]) {
			return errors.New("bad payload")
		}
		return nil
	}
	t.Run("certificate renewal", func(t *testing.T) {
		dir := t.TempDir()
		cert, key := filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem")
		renew := func() *x509.CertPool {
			pair := singTestTLS(t)
			roots := x509.NewCertPool()
			pem := []byte(pair["certificate"].(string))
			if !roots.AppendCertsFromPEM(pem) || os.WriteFile(cert, pem, 0600) != nil || os.WriteFile(key, []byte(pair["key"].(string)), 0600) != nil {
				t.Fatal("certificate fixture")
			}
			return roots
		}
		roots := renew()
		in, u := singFixture(t, "anytls", map[string]any{"tls": map[string]any{"enabled": true, "certificate_path": cert, "key_path": key}}, nil)
		body, e := SingConfig(in, u, rand.Text())
		if e != nil {
			t.Fatal(e)
		}
		cmd := start(sb, body)
		defer func() { cmd.Process.Kill(); cmd.Wait() }()
		ready(19763)
		verify := func(roots *x509.CertPool) {
			deadline := time.Now().Add(5 * time.Second)
			for {
				c, e := tls.DialWithDialer(&net.Dialer{Timeout: time.Second}, "tcp", "127.0.0.1:19880", &tls.Config{ServerName: "example.org", RootCAs: roots})
				if e == nil {
					c.Close()
					return
				}
				if time.Now().After(deadline) {
					t.Fatal(e)
				}
				time.Sleep(100 * time.Millisecond)
			}
		}
		verify(roots)
		verify(renew())
	})
	if os.Getenv("XUI_ISOLATED_TUN") == "1" {
		interfaces, e := net.Interfaces()
		if e != nil {
			t.Fatal(e)
		}
		for _, iface := range interfaces {
			if iface.Flags&net.FlagUp != 0 && iface.Name != "lo" {
				t.Fatal("requires isolated loopback namespace")
			}
		}
		for _, typ := range []string{"direct", "tproxy", "redirect", "tun"} {
			t.Run(typ, func(t *testing.T) {
				port := echo.Addr().(*net.TCPAddr).Port
				dest := "127.0.0.1:19880"
				if typ == "redirect" {
					dest = "127.0.0.1:19881"
				}
				if typ == "tproxy" {
					dest = "127.0.0.1:19882"
				}
				listener := map[string]any{}
				route := map[string]any{"rules": []any{map[string]any{"inbound": "managed", "action": "route", "outbound": "direct", "override_address": "127.0.0.1", "override_port": port}}}
				if typ == "tun" {
					listener["address"] = []string{"192.0.2.1/30"}
					listener["stack"] = "gvisor"
					dest = "192.0.2.2:19880"
				}
				if typ == "direct" {
					listener["override_address"] = "127.0.0.1"
					listener["override_port"] = port
					route = nil
				}
				in, u := singFixture(t, typ, listener, map[string]any{"route": route})
				body, e := SingConfig(in, u, rand.Text())
				if e != nil {
					t.Fatal(e)
				}
				cmd := start(sb, body)
				defer func() { cmd.Process.Kill(); cmd.Wait() }()
				ready(19763)
				conn, e := net.DialTimeout("tcp", dest, 2*time.Second)
				if e != nil {
					t.Fatal(e)
				}
				defer conn.Close()
				if e = transfer(conn, 8192); e != nil {
					t.Fatal(e)
				}
			})
		}
	}
	start(x, `{"log":{"loglevel":"none"},"inbounds":[{"protocol":"socks","listen":"127.0.0.1","port":19890,"settings":{"auth":"noauth"}}],"outbounds":[{"protocol":"freedom"}]}`)
	ready(19890)
	xc, err := connect(19890)
	if err != nil {
		t.Fatal(err)
	}
	defer xc.Close()
	for i, typ := range []string{"hysteria2", "anytls"} {
		cert := singTestTLS(t)
		in, users := singFixture(t, typ, map[string]any{"tls": cert}, singAllowPrivate)
		secret := rand.Text()
		server := func() *exec.Cmd {
			body, e := SingConfig(in, users, secret)
			if e != nil {
				t.Fatal(e)
			}
			c := start(sb, body)
			ready(19763)
			return c
		}
		main := server()
		proxy := func(port int) *exec.Cmd {
			c := start(sb, fmt.Sprintf(`{"log":{"disabled":true},"inbounds":[{"type":"socks","listen":"127.0.0.1","listen_port":%d}],"outbounds":[{"type":"%s","server":"127.0.0.1","server_port":19880,"password":"%s","tls":{"enabled":true,"server_name":"example.org","certificate":%q}}]}`, port, typ, users[0].Password, cert["certificate"]))
			ready(port)
			return c
		}
		old := 19891 + i*4
		proxy(old)
		sc, e := connect(old)
		if e != nil {
			t.Fatal(e)
		}
		xdone := make(chan error, 1)
		go func() { xdone <- transfer(xc, len(payload)) }()
		if e = transfer(sc, len(payload)); e != nil {
			t.Fatal(typ, "sing transfer", e)
		}
		if e = <-xdone; e != nil {
			t.Fatal(typ, "xray transfer", e)
		}
		stats := func(authorized bool) {
			req, _ := http.NewRequest("GET", "http://127.0.0.1:19763/connections", nil)
			if authorized {
				req.Header.Set("Authorization", "Bearer "+secret)
			}
			resp, e := singHTTP.Do(req)
			if e != nil {
				t.Fatal(e)
			}
			defer resp.Body.Close()
			if !authorized {
				if resp.StatusCode != 401 {
					t.Fatal("unprotected")
				}
				return
			}
			var v struct {
				UploadTotal, DownloadTotal int64
				Connections                []singConnection
			}
			if err := json.NewDecoder(resp.Body).Decode(&v); err != nil {
				t.Fatal(err)
			}
			t.Log(typ, "upload", v.UploadTotal, "download", v.DownloadTotal, "flows", len(v.Connections))
			if v.UploadTotal < int64(len(payload)) || v.DownloadTotal < int64(len(payload)) || len(v.Connections) != 1 {
				t.Fatal("totals")
			}
			s := singSample{port: 19763, secret: secret, connections: v.Connections}
			if s.closeFlow("../") == nil || s.closeFlow(v.Connections[0].ID) != nil {
				t.Fatal("flow close")
			}
			if transfer(sc, 8) == nil {
				t.Fatal("flow survived close")
			}
			sc.Close()
			sc, e = connect(old)
			if e != nil || transfer(sc, 8) != nil {
				t.Fatal("listener stopped after flow close")
			}
		}
		stats(false)
		stats(true)
		stop := func(cmd *exec.Cmd) {
			if e := cmd.Process.Signal(syscall.SIGTERM); e != nil {
				t.Fatal(e)
			}
			cmd.Wait()
		}
		stop(main)
		previous := users[0].Password
		users[0].Password = rand.Text()
		replacement := server()
		if e = transfer(sc, 8); e == nil {
			t.Fatal("old connection not revoked")
		}
		t.Log(typ, "existing flow unusable after stop", e)
		sc.Close()
		fresh := users[0].Password
		users[0].Password = previous
		proxy(old + 1)
		users[0].Password = fresh
		bad, err := connect(old + 1)
		if err == nil {
			err = transfer(bad, 8)
			bad.Close()
		}
		if err == nil {
			t.Fatal("old password still accepted")
		}
		t.Log(typ, "new request with previous credentials blocked", err)
		proxy(old + 2)
		good, e := connect(old + 2)
		if e != nil {
			t.Fatal(e)
		}
		if e = transfer(good, len(payload)); e != nil {
			t.Fatal(typ, "new credentials not usable", e)
		}
		if e = transfer(xc, len(payload)); e != nil {
			t.Fatal(typ, "Xray interrupted", e)
		}
		t.Log(typ, "new credentials and persistent Xray succeeded")
		good.Close()
		stop(replacement)
	}
}
