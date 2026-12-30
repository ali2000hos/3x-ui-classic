package coremgr

import (
	"context"
	"io"
	"net"
	"os/exec"
	"strings"
	"testing"
	"time"
)

func TestDNSHealthResponse(t *testing.T) {
	for _, tc := range []struct {
		mode, reply string
		ok          bool
	}{
		{"socks5", "\x05\x02", true}, {"socks5", "\x05\x00", false}, {"ssh", "SSH-2.0-HealthCheck\r\n", false}, {"ssh", "SSH-2.0- \r\n", false}, {"ssh", "notice\r\nSSH-2.0-Test\r\n", true}, {"tls:example.org", "bad", false},
	} {
		l, e := net.Listen("tcp4", "127.0.0.1:0")
		if e != nil {
			t.Fatal(e)
		}
		go func() {
			c, e := l.Accept()
			if e != nil {
				return
			}
			defer c.Close()
			c.SetDeadline(time.Now().Add(time.Second))
			c.Read(make([]byte, 4096))
			io.WriteString(c, tc.reply)
		}()
		ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
		err := probeDNSBackend(ctx, l.Addr().String(), tc.mode)
		cancel()
		l.Close()
		if (err == nil) != tc.ok {
			t.Errorf("%s %q: %v", tc.mode, tc.reply, err)
		}
	}
}

func TestDNSHealthScope(t *testing.T) {
	s := Instance{Name: "server", Kind: "dnstt-server", Port: 15353, Enabled: true, Options: map[string]string{"listen": "192.0.2.1", "domain": "pair.example"}}
	c := Instance{Name: "client", Kind: "vaydns-client", Enabled: true, Options: map[string]string{"domain": "pair.example", "peerPort": "15353", "peer": "192.0.2.1"}}
	m := &Manager{instances: map[string]Instance{}, jobs: map[string]*child{}}
	if _, err := m.Action("create", s); err == nil || !strings.Contains(err.Error(), "confirm remote") {
		t.Fatal(err)
	}
	if localDNSPair(s, c) {
		t.Fatal("native mismatch")
	}
	c.Options["dnsttCompat"] = "true"
	if !localDNSPair(s, c) {
		t.Fatal("missing compatible pair")
	}
	c.Options["peer"] = "192.0.2.2"
	for _, i := range []Instance{s, c} {
		m.instances[i.Name] = i
		m.jobs[i.Name] = &child{cmd: &exec.Cmd{}, ready: true}
	}
	if _, err := m.TestDNS(t.Context(), s.Name, "ssh"); err == nil || !strings.Contains(err.Error(), "listener only") {
		t.Fatal(err)
	}
	c.Options["peer"] = s.Options["listen"]
	if _, err := m.TestDNS(t.Context(), s.Name, "http"); err == nil || !strings.Contains(err.Error(), "choose socks5") {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := m.TestDNS(ctx, s.Name, "ssh"); err == nil {
		t.Fatal("canceled probe succeeded")
	}
	m.jobs[c.Name].ready = false
	for _, name := range []string{"unknown", c.Name} {
		if _, err := m.TestDNS(t.Context(), name, "socks5"); err == nil {
			t.Fatal(name)
		}
	}
}
