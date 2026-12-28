package service

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/http"
	"os"
	"strings"
	"time"
)

// Private deployments may deliberately use internal services. Strict mode
// constrains external HTTP destinations and certificate lookups, not local
// control connections between the panel and its own core.
func blockPrivateEgress() bool {
	return strings.EqualFold(os.Getenv("XUI_BLOCK_PRIVATE_EGRESS"), "true")
}

func publicDestination(ctx context.Context, host string) (string, error) {
	ips, err := net.DefaultResolver.LookupIPAddr(ctx, host)
	if err != nil || len(ips) == 0 {
		return "", errors.New("cannot resolve outbound host")
	}
	for _, ip := range ips {
		if ip.Zone != "" || !ip.IP.IsGlobalUnicast() || isBlockedIP(ip.IP) {
			return "", ErrCustomGeoSSRFBlocked
		}
	}
	return ips[0].IP.String(), nil
}

type publicRoundTripper struct{ base http.RoundTripper }

func (g publicRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	host := req.URL.Hostname()
	ip, err := publicDestination(req.Context(), host)
	if err != nil {
		return nil, err
	}
	base, ok := g.base.(*http.Transport)
	if !ok {
		return nil, errors.New("unsupported outbound transport in strict mode")
	}
	// Use the exact validated address even when an outbound SOCKS proxy
	// resolves names. Keep HTTP Host and TLS SNI for virtual hosts.
	t := base.Clone()
	defer t.CloseIdleConnections()
	t.DisableKeepAlives = true
	if t.TLSClientConfig == nil {
		t.TLSClientConfig = &tls.Config{}
	}
	if t.TLSClientConfig.ServerName == "" {
		t.TLSClientConfig.ServerName = host
	}
	next := req.Clone(req.Context())
	if next.Host == "" {
		next.Host = req.URL.Host
	}
	if port := req.URL.Port(); port != "" {
		next.URL.Host = net.JoinHostPort(ip, port)
	} else if strings.Contains(ip, ":") {
		next.URL.Host = "[" + ip + "]"
	} else {
		next.URL.Host = ip
	}
	return t.RoundTrip(next)
}
func externalTransport(base http.RoundTripper) http.RoundTripper {
	if base == nil {
		base = http.DefaultTransport
	}
	if blockPrivateEgress() {
		return publicRoundTripper{base}
	}
	return base
}
func externalClient(timeout time.Duration) *http.Client {
	return &http.Client{Timeout: timeout, Transport: externalTransport(nil)}
}
