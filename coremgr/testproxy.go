package coremgr

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
)

func (m *Manager) IsProxy(i Instance) bool {
	d, ok := drivers[i.Kind]
	return ok && d.Proxy(i)
}

// Test is an explicit end-to-end request. Routine polling never sends user traffic.
func (m *Manager) Test(ctx context.Context, name string) (string, error) {
	m.mu.Lock()
	i, ok := m.instances[name]
	active := ok && m.IsProxy(i) && m.jobs[name].alive()
	m.mu.Unlock()
	if !active {
		return "", errors.New("start a SOCKS instance before testing")
	}
	tr := &http.Transport{Proxy: http.ProxyURL(&url.URL{Scheme: "socks5", Host: addr(i)}), DisableKeepAlives: true}
	defer tr.CloseIdleConnections()
	client := &http.Client{Transport: tr, Timeout: 15 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	req, err := http.NewRequestWithContext(ctx, "GET", "https://www.cloudflare.com/cdn-cgi/trace", nil)
	if err != nil {
		return "", err
	}
	start := time.Now()
	resp, err := client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return "", fmt.Errorf("connectivity test HTTP %d", resp.StatusCode)
	}
	sc := bufio.NewScanner(io.LimitReader(resp.Body, 8192))
	var ip net.IP
	var country string
	for sc.Scan() {
		k, v, _ := strings.Cut(sc.Text(), "=")
		switch k {
		case "ip":
			ip = net.ParseIP(v)
		case "loc":
			if len(v) == 2 {
				country = v
			}
		}
	}
	if ip == nil {
		return "", errors.New("invalid connectivity response")
	}
	return fmt.Sprintf("%s %s · %d ms", ip, country, time.Since(start).Milliseconds()), nil
}
