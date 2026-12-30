package coremgr

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os/exec"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type accessTransport func(*http.Request) (*http.Response, error)

func (f accessTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestAccessProbes(t *testing.T) {
	for _, tc := range []struct {
		idx, code                 int
		location, challenge, body string
		pass                      bool
	}{
		{0, 401, "", "", "", true}, {1, 200, "", "", "", false}, {2, 302, "/welcome", "", "", true}, {2, 302, "https://other.invalid/welcome", "", "", false}, {3, 302, "/", "", "", false},
		{4, 403, "", "", "", false}, {5, 403, "", "challenge", "", true}, {6, 429, "", "", "", false}, {7, 200, "", "", "not available in your country", false}, {8, 302, "/sorry/", "", "", false},
	} {
		calls := 0
		ok := probeSites(t.Context(), accessTransport(func(req *http.Request) (*http.Response, error) {
			calls++
			if calls == 1 {
				return nil, errors.New("lost packet")
			}
			idx := calls - 2
			site := accessSites[idx]
			if req.URL.String() != site.url || req.Method != "GET" || req.Header.Get("Authorization") != "" {
				t.Fatal("unexpected request")
			}
			r := &http.Response{Request: req, StatusCode: site.want, Header: http.Header{}, Body: http.NoBody}
			if site.want == 0 {
				r.StatusCode = 200
			}
			if site.want == 302 {
				r.Header.Set("Location", "/welcome")
			}
			if idx == tc.idx {
				r.StatusCode = tc.code
				r.Header.Set("Location", tc.location)
				r.Header.Set("cf-mitigated", tc.challenge)
				r.Body = io.NopCloser(strings.NewReader(tc.body))
			}
			return r, nil
		}))
		if ok != tc.pass || ok && calls != 10 || !ok && calls != tc.idx+2 {
			t.Fatal(tc, calls)
		}
	}
}

func TestAnti403QualityFallback(t *testing.T) {
	m := &Manager{instances: map[string]Instance{}, jobs: map[string]*child{}}
	m.connections = &ConnectionManager{m: m}
	c := &m.connections.state
	c.Config.Monitor = true
	v := vpnChoice{Provider: "mullvad", Method: "wireguard", Account: "work", Failover: true, Anti403: true}
	r := &vpnRelay{}
	for k, name := range []string{"a", "b", "other"} {
		account := v.Account
		if k == 2 {
			account = "other"
		}
		m.instances[name] = Instance{Name: name, Port: 10000 + k, Kind: VPN, Options: map[string]string{"provider": v.Provider, "account": account, "method": v.Method}}
		m.jobs[name] = &child{cmd: &exec.Cmd{}, ready: true, done: make(chan struct{})}
		c.Stats = append(c.Stats, ConnectionStats{Name: name, Score: 50 + 20*k, Healthy: true, generation: m.jobs[name].done})
	}
	var n atomic.Int32
	probe := func(_ context.Context, s string) bool {
		if n.Add(1) == 1 && s != "127.0.0.1:10001" {
			t.Error("wrong quality order")
		}
		return s == "127.0.0.1:10000"
	}
	var wg sync.WaitGroup
	for range 32 {
		wg.Go(func() {
			if m.checkedTarget(t.Context(), v, r, probe) != "127.0.0.1:10000" {
				t.Error("wrong exit")
			}
		})
	}
	wg.Wait()
	if n.Load() != 2 {
		t.Fatal(n.Load())
	}
	m.jobs["a"].access = vpnAccess{}
	if m.checkedTarget(t.Context(), v, r, func(context.Context, string) bool { return false }) != "" {
		t.Fatal("fail open")
	}
	v.Anti403 = false
	if m.vpnTargetLocked(v, &vpnRelay{}) != "127.0.0.1:10001" {
		t.Fatal("changed normal auto")
	}
}

// Real SOCKS and TLS, with all nine names served by a local HTTPS peer.
func TestAccessSOCKS(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Host {
		case "api.anthropic.com", "api.groq.com":
			w.WriteHeader(401)
		case "aistudio.google.com":
			http.Redirect(w, r, "/welcome", http.StatusFound)
		default:
			w.WriteHeader(200)
		}
	}))
	defer server.Close()
	l := connectionListener(t)
	var wg sync.WaitGroup
	defer func() { l.Close(); wg.Wait() }()
	wg.Go(func() {
		for _, site := range accessSites {
			c, e := l.Accept()
			if e != nil {
				return
			}
			defer c.Close()
			c.SetDeadline(time.Now().Add(4 * time.Second))
			var buf [260]byte
			if _, e = io.ReadFull(c, buf[:3]); e != nil {
				return
			}
			c.Write([]byte{5, 0})
			if _, e = io.ReadFull(c, buf[:5]); e != nil || buf[3] != 3 {
				t.Error("expected remote DNS")
				return
			}
			n := int(buf[4])
			if _, e = io.ReadFull(c, buf[:n+2]); e != nil || !strings.HasPrefix(site.url, "https://"+string(buf[:n])+"/") {
				t.Error("wrong SOCKS target")
				return
			}
			peer, e := net.DialTimeout("tcp", server.Listener.Addr().String(), time.Second)
			if e != nil {
				t.Error(e)
				return
			}
			c.Write([]byte{5, 0, 0, 1, 127, 0, 0, 1, 0, 1})
			wg.Go(func() { io.Copy(peer, c) })
			io.Copy(c, peer)
			peer.Close()
			c.Close()
		}
	})
	tr := probeTransport(l.Addr().String())
	tr.TLSClientConfig = server.Client().Transport.(*http.Transport).TLSClientConfig.Clone()
	tr.TLSClientConfig.ServerName = "example.com"
	if !probeSites(t.Context(), tr) {
		t.Fatal("SOCKS access failed")
	}
}
