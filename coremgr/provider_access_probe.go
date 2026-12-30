package coremgr

import (
	"context"
	"io"
	"net/http"
	"regexp"
	"strings"
	"time"
)

type accessSite struct {
	url  string
	want int
}

var accessSites = []accessSite{
	{"https://api.anthropic.com/v1/models", 401},
	{"https://api.groq.com/openai/v1/models", 401},
	{"https://aistudio.google.com/", 302},
	{"https://developer.android.com/", 200},
	{"https://developers.cloudflare.com/", 0},
	{"https://challenges.cloudflare.com/", 0},
	{"https://console.groq.com/", 0},
	{"https://notebooklm.google.com/", 0},
	{"https://muse.ai/", 0},
}
var accessBlock = regexp.MustCompile(`(?i)you have been blocked|unavailable-in-region|not available in your (country|region)|not supported in your country|isn.t currently supported in your|unusual traffic|/sorry/`)

func accessOK(site accessSite, resp *http.Response) bool {
	defer resp.Body.Close()
	code := resp.StatusCode
	if code == 403 {
		return strings.EqualFold(strings.TrimSpace(resp.Header.Get("cf-mitigated")), "challenge")
	}
	if code == 429 || code >= 500 || site.want != 0 && code != site.want {
		return false
	}
	location := resp.Header.Get("Location")
	if site.want == 302 {
		u, err := resp.Location()
		if err != nil || u.Scheme != "https" || u.Host != "aistudio.google.com" || u.Path != "/welcome" {
			return false
		}
	}
	data, _ := io.ReadAll(io.LimitReader(resp.Body, 8192))
	return !accessBlock.MatchString(location) && !accessBlock.Match(data)
}

func checkAccess(ctx context.Context, address string) bool {
	tr := probeTransport(address)
	defer tr.CloseIdleConnections()
	return probeSites(ctx, tr)
}

func probeSites(ctx context.Context, tr http.RoundTripper) bool {
	// RoundTrip never follows redirects or inherits cookies or proxy settings.
	for _, site := range accessSites {
		var resp *http.Response
		for attempt := 0; attempt < 2 && ctx.Err() == nil; attempt++ {
			req, _ := http.NewRequestWithContext(ctx, http.MethodGet, site.url, nil)
			req.Header.Set("Accept-Language", "en-US")
			req.Header.Set("Cache-Control", "no-store")
			var err error
			resp, err = tr.RoundTrip(req)
			if err == nil {
				break
			}
			resp = nil
		}
		if resp == nil || !accessOK(site, resp) {
			return false
		}
	}
	return true
}

// Guarded by Manager.mu. A single flight covers all listeners sharing this process.
type vpnAccess struct {
	pending chan struct{}
	until   time.Time
	passed  bool
}

func (a vpnAccess) denied() bool { return !a.passed && time.Now().Before(a.until) }

func (m *Manager) checkedTarget(ctx context.Context, v vpnChoice, r *vpnRelay, probe func(context.Context, string) bool) string {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	for ctx.Err() == nil {
		m.mu.Lock()
		target := m.vpnTargetLocked(v, r)
		if target == "" {
			m.mu.Unlock()
			return ""
		}
		j := m.jobs[r.active]
		a := &j.access
		if a.passed && time.Now().Before(a.until) {
			m.mu.Unlock()
			return target
		}
		if wait := a.pending; wait != nil {
			m.mu.Unlock()
			select {
			case <-ctx.Done():
				return ""
			case <-wait:
				continue
			}
		}
		wait := make(chan struct{})
		a.pending = wait
		m.mu.Unlock()
		trial, stop := context.WithTimeout(ctx, 8*time.Second)
		ok := probe(trial, target)
		stop()
		m.mu.Lock()
		if a.pending == wait {
			a.pending = nil
			if ctx.Err() == nil {
				a.passed = ok
				a.until = time.Now().Add(10 * time.Minute)
			}
		}
		close(wait)
		m.mu.Unlock()
	}
	return ""
}
