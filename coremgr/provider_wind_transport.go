package coremgr

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"io"
	"net"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/websocket"
)

// The OpenVPN name authenticates the inside tunnel. It is not necessarily
// the identity of the outer TLS listener. Never guess one from the other.
func windOpenVPN(method, raw, extra string, start bool) (map[string]any, func(), error) {
	var o struct{ Endpoint, ServerName, Username, Password string }
	bad := errors.New("Windscribe requires a verified TLS name and public endpoint, a single TCP OpenVPN profile with verify-x509-name, and service credentials")
	if !providerJSON(extra, &o) || !dnsName(o.ServerName) {
		return nil, nil, bad
	}
	host, port, err := net.SplitHostPort(o.Endpoint)
	if err != nil || !providerPublicIP(host) || !dnsNumber(port, 65535) {
		return nil, nil, bad
	}
	credentials, _ := json.Marshal(map[string]string{"username": o.Username, "password": o.Password})
	ep, err := providerEndpoint("openvpn", raw, string(credentials))
	if err != nil {
		return nil, nil, bad
	}
	trust, _ := ep["tls"].(map[string]any)
	name, _ := trust["server_name"].(string)
	network, _ := ep["network"].(string)
	if !dnsName(name) || trust["server_name_type"] != "name" || !strings.HasPrefix(network, "tcp") || ep["servers"] != nil {
		return nil, nil, bad
	}
	// Even the check-only config has no direct route to the original server.
	ep["network"], ep["server"], ep["server_port"] = "tcp4", "127.0.0.1", 1
	if !start {
		return ep, nil, nil
	}
	cleanup, err := startWindTransport(ep, method, o.Endpoint, &tls.Config{ServerName: o.ServerName, MinVersion: tls.VersionTLS12})
	if err != nil {
		return nil, nil, err
	}
	return ep, cleanup, nil
}

func dialWindTransport(ctx context.Context, method, target string, cfg *tls.Config) (net.Conn, error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	if method == "stealth" {
		return (&tls.Dialer{Config: cfg}).DialContext(ctx, "tcp4", target)
	}
	if method != "wstunnel" {
		return nil, errors.New("invalid Windscribe transport")
	}
	ws, err := websocket.NewConfig("wss://"+target+"/tcp/127.0.0.1/1194", "https://"+cfg.ServerName)
	if err != nil {
		return nil, err
	}
	ws.TlsConfig = cfg
	conn, err := ws.DialContext(ctx)
	if err != nil {
		return nil, err
	}
	conn.PayloadType = websocket.BinaryFrame
	return conn, nil
}

// One loopback stream per OpenVPN process. Its owner closes the bridge on
// stop, failed preflight or restart. No redirects, host routes or proxy env.
func startWindTransport(ep map[string]any, method, target string, cfg *tls.Config) (func(), error) {
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	ep["server_port"] = l.Addr().(*net.TCPAddr).Port
	ctx, cancel := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	wg.Go(func() {
		for {
			local, err := l.Accept()
			if err != nil {
				return
			}
			if ctx.Err() != nil {
				local.Close()
				return
			}
			remote, err := dialWindTransport(ctx, method, target, cfg)
			if err != nil {
				local.Close()
				continue
			}
			windCopy(ctx, local, remote)
		}
	})
	return func() { cancel(); l.Close(); wg.Wait() }, nil
}

func windCopy(ctx context.Context, a, b net.Conn) {
	closePair := func() {
		a.SetDeadline(time.Now())
		b.SetDeadline(time.Now())
	}
	stop := context.AfterFunc(ctx, closePair)
	defer stop()
	var wg sync.WaitGroup
	wg.Go(func() { io.Copy(b, a); closePair() })
	io.Copy(a, b)
	closePair()
	wg.Wait()
	a.Close()
	b.Close()
}
