package job

import (
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/mhsanaei/3x-ui/v2/logger"
	"github.com/mhsanaei/3x-ui/v2/web/service"
)

// TunnelHealthJob restarts Xray after repeated failed requests to a test URL.
// It exists only when XUI_TUNNEL_HEALTH_MONITOR is set (ported from upstream's tunnelmonitor).
type TunnelHealthJob struct {
	Interval     time.Duration
	url          string
	client       *http.Client
	threshold    int
	cooldown     time.Duration
	failures     int
	lastRecovery time.Time
	restart      func() error
	running      sync.Mutex
}

// NewTunnelHealthJob reads XUI_TUNNEL_HEALTH_*; it returns nil when the monitor is off.
func NewTunnelHealthJob() *TunnelHealthJob {
	on := strings.ToLower(strings.TrimSpace(os.Getenv("XUI_TUNNEL_HEALTH_MONITOR")))
	if on != "true" && on != "1" && on != "yes" && on != "on" {
		return nil
	}
	duration := func(name string, fallback time.Duration) time.Duration {
		if d, err := time.ParseDuration(strings.TrimSpace(os.Getenv(name))); err == nil && d >= time.Second {
			return d
		}
		return fallback
	}
	threshold, _ := strconv.Atoi(strings.TrimSpace(os.Getenv("XUI_TUNNEL_HEALTH_FAILURES")))
	if threshold < 1 {
		threshold = 3
	}
	test := strings.TrimSpace(os.Getenv("XUI_TUNNEL_HEALTH_URL"))
	if test == "" {
		test = "https://www.cloudflare.com/cdn-cgi/trace"
	}
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.DisableKeepAlives = true // every probe must open a new path through the tunnel
	if proxy := strings.TrimSpace(os.Getenv("XUI_TUNNEL_HEALTH_PROXY")); proxy != "" {
		u, err := url.Parse(proxy)
		if err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https" && u.Scheme != "socks5") {
			logger.Warning("Tunnel health monitor off: XUI_TUNNEL_HEALTH_PROXY must be an http, https or socks5 URL")
			return nil
		}
		transport.Proxy = http.ProxyURL(u)
	} else {
		logger.Warning("Tunnel health monitor has no XUI_TUNNEL_HEALTH_PROXY: it tests the host's own connection, not the tunnel")
	}
	xrayService := &service.XrayService{}
	return &TunnelHealthJob{
		Interval:  duration("XUI_TUNNEL_HEALTH_INTERVAL", 30*time.Second),
		url:       test,
		client:    &http.Client{Transport: transport, Timeout: duration("XUI_TUNNEL_HEALTH_TIMEOUT", 10*time.Second)},
		threshold: threshold,
		cooldown:  duration("XUI_TUNNEL_HEALTH_COOLDOWN", 5*time.Minute),
		// a core the admin stopped stays stopped
		restart: func() error { return xrayService.ApplyPendingRestart(true) },
	}
}

// Run probes once and restarts Xray when the failures reach the threshold.
func (j *TunnelHealthJob) Run() {
	if !j.running.TryLock() {
		return
	}
	defer j.running.Unlock()

	err := j.probe()
	if err == nil {
		j.failures = 0
		return
	}
	j.failures = min(j.failures+1, j.threshold)
	logger.Warningf("Tunnel health check failed (%d/%d): %v", j.failures, j.threshold, err)
	if j.failures < j.threshold || time.Since(j.lastRecovery) < j.cooldown {
		return
	}
	logger.Warning("Tunnel health monitor restarts Xray")
	if err := j.restart(); err != nil {
		logger.Warning("Tunnel health monitor: restart failed:", err)
		return
	}
	j.lastRecovery, j.failures = time.Now(), 0
}

func (j *TunnelHealthJob) probe() error {
	resp, err := j.client.Get(j.url)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	if resp.StatusCode >= 400 {
		return fmt.Errorf("HTTP status %d", resp.StatusCode)
	}
	return nil
}
