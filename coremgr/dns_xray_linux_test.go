package coremgr

import (
	"bytes"
	"context"
	"crypto/rand"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/mhsanaei/3x-ui/v2/internal/testport"
	"github.com/mhsanaei/3x-ui/v2/xray"
	"golang.org/x/net/proxy"
)

// Run only in an isolated test namespace. Check the actual Xray user counters,
// independent of DNS bandwidth and the driver's own process metrics.
func TestDNSXrayAccounting(t *testing.T) {
	bin := os.Getenv("DNS_TEST_XRAY")
	if bin == "" || len(drivers["masterdns-server"].Releases) == 0 {
		t.Skip("requires the isolated DNS lab and Xray")
	}
	origin, e := net.Listen("tcp4", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	defer origin.Close()
	go func() {
		for {
			c, e := origin.Accept()
			if e != nil {
				return
			}
			go func() { defer c.Close(); c.SetDeadline(time.Now().Add(2 * time.Minute)); io.Copy(c, c) }()
		}
	}()
	const size = 4096
	for _, kind := range []string{"dnstt", "slipstream", "vaydns", "masterdns"} {
		t.Run(kind, func(t *testing.T) {
			server, client := Instance{}, Instance{}
			fixtures := os.Getenv("DNS_CORE_FIXTURES")
			switch kind {
			case "masterdns":
				server, client = masterDNSPair(t)
				server.Version = drivers[server.Kind].Releases[0].Version
				client.Version = server.Version
				fixtures = filepath.Join(os.Getenv("MASTERDNS_FIXTURES"), server.Version)
			case "vaydns":
				server, client = vayTestPair(t, true, true)
			default:
				server, client = dnsTestPair(t, kind)
			}
			backend, apiPort := testport.TCP(t), testport.TCP(t)
			password := rand.Text()
			cfg := fmt.Sprintf(`{"log":{"loglevel":"none"},"stats":{},"api":{"tag":"api","listen":"127.0.0.1:%d","services":["StatsService"]},"policy":{"levels":{"0":{"statsUserUplink":true,"statsUserDownlink":true}}},"inbounds":[{"listen":"127.0.0.1","port":%d,"tag":"protected","protocol":"socks","settings":{"auth":"password","accounts":[{"user":"member","pass":"%s"}]}}],"outbounds":[{"protocol":"freedom"}]}`, apiPort, backend, password)
			cmd := exec.CommandContext(t.Context(), bin, "run", "-c", "stdin:")
			cmd.Stdin = strings.NewReader(cfg)
			if e := cmd.Start(); e != nil {
				t.Fatal(e)
			}
			defer func() { cmd.Process.Kill(); cmd.Wait() }()
			m, e := New(t.TempDir())
			if e != nil {
				t.Fatal(e)
			}
			defer m.Close()
			server.Port, client.Port = testport.UDP(t), testport.TCP(t)
			server.Options["targetPort"] = strconv.Itoa(backend)
			client.Options["peerPort"] = strconv.Itoa(server.Port)
			server.Options["listen"] = os.Getenv("DNS_CORE_IP")
			client.Options["peer"] = server.Options["listen"]
			for _, i := range []Instance{server, client} {
				dnsTestInstall(t, m, fixtures, i)
				for _, op := range []string{"create", "start"} {
					if _, e = m.ConfirmedAction(op, i, true); e != nil {
						t.Fatal(op, e)
					}
				}
			}
			until := time.Now().Add(25 * time.Second)
			for {
				m.Tick()
				ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
				_, e = m.TestDNS(ctx, client.Name, "socks5")
				cancel()
				if e == nil {
					break
				}
				if time.Now().After(until) {
					t.Fatal(e)
				}
				time.Sleep(150 * time.Millisecond)
			}
			var api xray.XrayAPI
			if e = api.Init(apiPort); e != nil {
				t.Fatal(e)
			}
			defer api.Close()
			for n, pass := range []string{"invalid", password, password} {
				d, e := proxy.SOCKS5("tcp", addr(client), &proxy.Auth{User: "member", Password: pass}, &net.Dialer{Timeout: 5 * time.Second})
				if e != nil {
					t.Fatal(e)
				}
				ctx, cancel := context.WithTimeout(t.Context(), 12*time.Second)
				c, e := d.(proxy.ContextDialer).DialContext(ctx, "tcp", origin.Addr().String())
				cancel()
				if n == 0 {
					if e == nil {
						c.Close()
						t.Fatal("wrong password accepted")
					}
				} else {
					if e != nil {
						t.Fatal(e)
					}
					defer c.Close()
					c.SetDeadline(time.Now().Add(15 * time.Second))
					sent, got := make([]byte, size), make([]byte, size)
					rand.Read(sent)
					if _, e = c.Write(sent); e != nil {
						t.Fatal(e)
					}
					if _, e = io.ReadFull(c, got); e != nil || !bytes.Equal(sent, got) {
						t.Fatal("transfer mismatch", e)
					}
					c.Close()
				}
				want := int64(n * size)
				if n == 2 && os.Getenv("DNS_STRESS") == "1" {
					want += dnsStress(t, m, d.(proxy.ContextDialer), origin.Addr().String())
				}
				limit := time.Now().Add(3 * time.Second)
				for {
					_, users, e := api.GetTraffic(false)
					if e != nil {
						t.Fatal(e)
					}
					var up, down int64
					for _, u := range users {
						if u.Email != "member" {
							t.Fatal("unexpected user")
						}
						up += u.Up
						down += u.Down
					}
					if up == want && down == up {
						t.Log("Xray", n, up, down)
						break
					}
					if time.Now().After(limit) {
						t.Fatalf("Xray %d: up %d down %d want %d", n, up, down, want)
					}
					time.Sleep(50 * time.Millisecond)
				}
			}
		})
	}
}

// DNS_STRESS=1 adds one minute of concurrent authenticated echo per core.
func dnsStress(t *testing.T, m *Manager, d proxy.ContextDialer, destination string) int64 {
	const workers = 8
	const duration = time.Minute
	done := make(chan int64, workers)
	start := time.Now()
	for range workers {
		go func() {
			var total int64
			defer func() { done <- total }()
			ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
			c, err := d.DialContext(ctx, "tcp", destination)
			cancel()
			if err != nil {
				t.Error(err)
				return
			}
			defer c.Close()
			sent, got := make([]byte, 4096), make([]byte, 4096)
			for time.Since(start) < duration {
				c.SetDeadline(time.Now().Add(15 * time.Second))
				rand.Read(sent)
				if _, err = c.Write(sent); err != nil {
					t.Error(err)
					return
				}
				if _, err = io.ReadFull(c, got); err != nil || !bytes.Equal(sent, got) {
					t.Error("stress echo mismatch", err)
					return
				}
				total += int64(len(got))
			}
		}()
	}
	m.Snapshot()
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	var peakRSS, total, minimum int64
	var cpu float64
	samples := 0
	for n := 0; n < workers; {
		select {
		case <-ticker.C:
			var rss int64
			for _, s := range m.Snapshot().Instances {
				if !s.Running || s.RSS == 0 {
					t.Errorf("%s missing process metrics", s.Kind)
				}
				rss += int64(s.RSS)
				cpu += s.CPU
			}
			peakRSS = max(peakRSS, rss)
			samples++
		case bytes := <-done:
			if n == 0 || bytes < minimum {
				minimum = bytes
			}
			n++
			total += bytes
		}
	}
	if minimum == 0 || samples == 0 {
		t.Fatal("no sustained traffic")
	}
	t.Logf("stress workers=%d elapsed=%s bytes/direction=%d min/worker=%d samples=%d pair_peak_RSS=%d pair_avg_CPU=%.2f%%", workers, time.Since(start), total, minimum, samples, peakRSS, cpu/float64(samples))
	return total
}
