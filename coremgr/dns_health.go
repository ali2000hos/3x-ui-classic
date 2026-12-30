package coremgr

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"time"
)

func dnsServer(kind string) bool {
	switch kind {
	case "dnstt-server", "slipstream-server", "vaydns-server", "masterdns-server":
		return true
	}
	return false
}

func dnsClient(kind string) bool {
	base, ok := strings.CutSuffix(kind, "-client")
	return ok && dnsServer(base+"-server")
}

// A listening client socket alone is not proof of a working tunnel.
// Send a bounded greeting to the configured backend. Never log replies.
func probeDNSBackend(ctx context.Context, address, mode string) error {
	host, secure := strings.CutPrefix(mode, "tls:")
	if mode != "socks5" && mode != "ssh" && !(secure && (dnsName(host) || net.ParseIP(host) != nil)) {
		return errors.New("choose socks5, ssh or tls:<certificate host>")
	}
	ctx, cancel := context.WithTimeout(ctx, 12*time.Second)
	defer cancel()
	c, err := (&net.Dialer{}).DialContext(ctx, "tcp", address)
	if err != nil {
		return errors.New("client listener unavailable")
	}
	defer c.Close()
	deadline, _ := ctx.Deadline()
	if err = c.SetDeadline(deadline); err != nil {
		return err
	}
	stop := context.AfterFunc(ctx, func() { c.Close() })
	defer stop()
	switch mode {
	case "socks5":
		var reply [2]byte
		if _, err = c.Write([]byte{5, 1, 2}); err == nil {
			if _, err = io.ReadFull(c, reply[:]); err == nil && reply == [2]byte{5, 2} {
				return nil
			}
		}
	case "ssh":
		if _, err = c.Write([]byte("SSH-2.0-HealthCheck\r\n")); err == nil {
			r := bufio.NewReader(io.LimitReader(c, 1024))
			for {
				line, e := r.ReadString('\n')
				if e != nil {
					break
				}
				if strings.HasPrefix(line, "SSH-2.0-") && line != "SSH-2.0-HealthCheck\r\n" && len(strings.TrimSpace(line)) > 8 && line[8] > 32 && len(line) <= 255 {
					return nil
				}
			}
		}
	default:
		if tls.Client(c, &tls.Config{ServerName: host, MinVersion: tls.VersionTLS12}).HandshakeContext(ctx) == nil {
			return nil
		}
	}
	return errors.New("no expected backend response through tunnel; check credentials, route and probe type")
}

var dnsChecks = make(chan struct{}, 4)

// A server check requires a managed client targeting that listener directly.
// Do not confuse a resolver or an unrelated remote peer with a local server.
func localDNSPair(server, client Instance) bool {
	family := func(i Instance) string {
		f, _, _ := strings.Cut(i.Kind, "-")
		if f == "vaydns" && i.Options["dnsttCompat"] == "true" {
			return "dnstt"
		}
		return f
	}
	if !dnsServer(server.Kind) || !dnsClient(client.Kind) || family(server) != family(client) ||
		client.Options["peerPort"] != strconv.Itoa(server.Port) || !strings.EqualFold(client.Options["domain"], server.Options["domain"]) {
		return false
	}
	listen := net.ParseIP(dnsHost(server.Options["listen"]))
	peer := net.ParseIP(dnsHost(client.Options["peer"]))
	return listen != nil && !listen.IsUnspecified() && listen.Equal(peer)
}

func (m *Manager) TestDNS(ctx context.Context, name, mode string) (string, error) {
	select {
	case dnsChecks <- struct{}{}:
		defer func() { <-dnsChecks }()
	default:
		return "", errors.New("too many tunnel checks")
	}
	m.mu.Lock()
	active := func(i Instance) bool {
		c := m.jobs[i.Name]
		return !m.closed && i.Enabled && !m.paused(i.Kind) && c != nil && c.alive() && c.ready
	}
	target := m.instances[name]
	if !active(target) || !(dnsServer(target.Kind) || dnsClient(target.Kind)) {
		m.mu.Unlock()
		return "", errors.New("start a managed DNS tunnel and wait for listener readiness")
	}
	client := target
	if dnsServer(target.Kind) {
		client = Instance{}
		for _, i := range m.instances {
			if active(i) && localDNSPair(target, i) && (client.Name == "" || i.Name < client.Name) {
				client = i
			}
		}
		if client.Name == "" {
			m.mu.Unlock()
			return "", errors.New("listener only: test from a matching client targeting this server")
		}
	}
	started, peerStarted := m.jobs[name].cmd, m.jobs[client.Name].cmd
	m.mu.Unlock()
	start := time.Now()
	if e := probeDNSBackend(ctx, addr(client), mode); e != nil {
		return "", e
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if !active(target) || !active(client) || started != m.jobs[name].cmd || peerStarted != m.jobs[client.Name].cmd {
		return "", errors.New("tunnel changed during probe")
	}
	label, _, _ := strings.Cut(mode, ":")
	return fmt.Sprintf("%s via %s · %s backend response · %d ms", name, client.Name, label, time.Since(start).Milliseconds()), nil
}
