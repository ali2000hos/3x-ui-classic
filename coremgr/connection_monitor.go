package coremgr

import (
	"context"
	"github.com/mhsanaei/3x-ui/v2/internal/probecause"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/url"
	"sync"
	"time"
)

const connectionSampleSize = 16384
const connectionSampleURL = "https://speed.cloudflare.com/__down?bytes=16384"

// A fixed endpoint and request size avoid arbitrary probe destinations and
// large speed tests. Bytes counts response payload, not TLS or tunnel overhead.
func measureConnection(ctx context.Context, address string) ConnectionStats {
	tr := probeTransport(address)
	defer tr.CloseIdleConnections()
	return measureTransfer(ctx, tr)
}

func probeTransport(address string) *http.Transport {
	// A transport can finish a SOCKS handshake after its HTTP request has
	// been cancelled. Bound the underlying socket as well as the request.
	deadline := time.Now().Add(12 * time.Second)
	dialer := net.Dialer{Deadline: deadline}
	return &http.Transport{
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			conn, err := dialer.DialContext(ctx, network, addr)
			if err == nil {
				conn.SetDeadline(deadline)
			}
			return conn, err
		},
		Proxy:             http.ProxyURL(&url.URL{Scheme: "socks5", Host: address}),
		DisableKeepAlives: true, DisableCompression: true, MaxResponseHeaderBytes: 8192,
	}

}

func measureTransfer(ctx context.Context, transport http.RoundTripper) ConnectionStats {
	client := http.Client{Transport: transport, Timeout: 12 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, connectionSampleURL, nil)
	if err != nil {
		return ConnectionStats{}
	}
	req.Header.Set("Cache-Control", "no-store")
	start := time.Now()
	stage := "tcp"
	var mu sync.Mutex
	set := func(s string) { mu.Lock(); stage = s; mu.Unlock() }
	trace := &httptrace.ClientTrace{
		TLSHandshakeStart: func() { set("tls") },
		GotConn:           func(httptrace.GotConnInfo) { set("send") },
		WroteRequest: func(info httptrace.WroteRequestInfo) {
			if info.Err == nil {
				set("receive")
			}
		},
	}
	resp, err := client.Do(req.WithContext(httptrace.WithClientTrace(req.Context(), trace)))
	if err != nil {
		mu.Lock()
		defer mu.Unlock()
		return ConnectionStats{Failure: probecause.Classify(err, stage)}
	}
	defer resp.Body.Close()
	elapsed := time.Since(start)
	result := ConnectionStats{LatencyMS: elapsed.Milliseconds()}
	if resp.StatusCode != http.StatusOK || (resp.ContentLength >= 0 && resp.ContentLength != connectionSampleSize) {
		switch resp.StatusCode {
		case 401, 403, 407:
			result.Failure = "auth"
		case 429:
			result.Failure = "rate_limit"
		case 200:
			result.Failure = "receive"
		default:
			result.Failure = "http"
		}
		return result
	}
	n, err := io.CopyN(io.Discard, resp.Body, connectionSampleSize)
	result.Bytes = n
	if err != nil {
		result.Failure = probecause.Classify(err, "receive")
	}
	if err == nil && n == connectionSampleSize {
		result.Healthy = true
		// Include handshake latency. This is measured small-transfer goodput,
		// not a claim about sustained capacity.
		result.SpeedBPS = n * int64(time.Second) / max(int64(time.Since(start)), int64(time.Millisecond))
	}
	return result
}

func (c *ConnectionManager) generationLocked(name string) <-chan struct{} {
	if c.targetLocked(name) == "" {
		return nil
	}
	return c.m.jobs[name].done
}

func (c *ConnectionManager) monitor(ctx context.Context) {
	for {
		c.m.mu.Lock()
		cfg := c.state.Config
		if ctx.Err() != nil {
			c.m.mu.Unlock()
			return
		}
		interval := time.Duration(cfg.Interval) * time.Second
		if delay := time.Until(c.lastProbe.Add(interval)); delay > 0 {
			c.m.mu.Unlock()
			select {
			case <-ctx.Done():
				return
			case <-time.After(delay):
				continue
			}
		}
		// Reserve the entire round before doing I/O. Repeated configuration
		// changes cannot force extra rounds inside this interval.
		c.lastProbe = time.Now()
		targets := make([]string, len(cfg.Candidates))
		samples := make([]ConnectionStats, len(targets))
		for k, n := range cfg.Candidates {
			targets[k] = c.targetLocked(n)
			samples[k].generation = c.generationLocked(n)
		}
		c.m.mu.Unlock()
		var probes sync.WaitGroup
		for k, target := range targets {
			if target != "" {
				probes.Go(func() {
					result := c.measure(ctx, target)
					result.generation = samples[k].generation
					samples[k] = result
				})
			}
		}
		probes.Wait()
		c.m.mu.Lock()
		if ctx.Err() != nil {
			c.m.mu.Unlock()
			return
		}
		notify := c.recordLocked(samples, time.Now())
		c.m.mu.Unlock()
		if notify != nil {
			notify()
		}
	}
}

func (s ConnectionStats) streak(ok bool, n int) bool {
	if ok {
		return s.passed >= n
	}
	if len(s.History) < n {
		return false
	}
	for _, v := range s.History[len(s.History)-n:] {
		if v != ok {
			return false
		}
	}
	return true
}

func (c *ConnectionManager) recordLocked(samples []ConnectionStats, now time.Time) func() {
	cfg := c.state.Config
	var active, preferred, best ConnectionStats
	for k, s := range samples {
		old := c.state.Stats[k]
		s.Name = old.Name
		if !s.Healthy && s.Failure == "" {
			s.Failure = "core"
		}
		if s.generation != c.generationLocked(s.Name) {
			// A replaced process owns this port now. Keep prior observations
			// for history only, never attribute the old probe to its replacement.
			c.state.Stats[k] = ConnectionStats{Name: s.Name, History: old.History, SuccessRate: old.SuccessRate}
			continue
		}
		if s.Healthy {
			s.passed = 1
			if s.generation == old.generation {
				s.passed += old.passed
			}
		}
		s.Checked = now.Unix()
		s.History = append(old.History, s.Healthy)
		if len(s.History) > 24 {
			s.History = s.History[1:]
		}
		successes := 0
		for _, ok := range s.History {
			if ok {
				successes++
			}
		}
		s.SuccessRate = 100 * successes / len(s.History)
		// Reliability dominates; latency and measured transfer rate add 20 each.
		if s.Healthy {
			s.Score = s.SuccessRate*60/100 + int(max(0, 20-s.LatencyMS/100)) + int(min(20, s.SpeedBPS/8192))
		}
		c.state.Stats[k] = s
		if s.Name == c.state.Active {
			active = s
		}
		if s.Name == cfg.Preferred {
			preferred = s
		}
		if s.Name != cfg.Preferred && s.streak(true, 2) && (best.Name == "" || s.Score > best.Score) {
			best = s
		}
	}
	if !cfg.Auto || now.Sub(c.lastChange) < 2*time.Duration(cfg.Interval)*time.Second {
		return nil
	}
	if preferred.Name != active.Name && preferred.streak(true, 3) {
		return c.selectLocked(preferred.Name, "failback", now)
	}
	if active.streak(false, 2) && best.Name != "" {
		return c.selectLocked(best.Name, "failover", now)
	}
	return nil
}
