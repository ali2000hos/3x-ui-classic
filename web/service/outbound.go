package service

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"runtime"
	"strings"
	"time"

	"github.com/mhsanaei/3x-ui/v2/config"
	"github.com/mhsanaei/3x-ui/v2/database"
	"github.com/mhsanaei/3x-ui/v2/database/model"
	"github.com/mhsanaei/3x-ui/v2/logger"
	"github.com/mhsanaei/3x-ui/v2/util/json_util"
	"github.com/mhsanaei/3x-ui/v2/util/xraycompat"
	"github.com/mhsanaei/3x-ui/v2/xray"

	"gorm.io/gorm"
)

// OutboundService provides business logic for managing Xray outbound configurations.
// It handles outbound traffic monitoring and statistics.
type OutboundService struct{}

// testSemaphore limits concurrent outbound tests to prevent resource exhaustion.
var testSemaphore = make(chan struct{}, 2)

func (s *OutboundService) addOutboundTraffic(tx *gorm.DB, traffics []*xray.Traffic) error {
	if len(traffics) == 0 {
		return nil
	}

	var err error

	for _, traffic := range traffics {
		if traffic.IsOutbound {

			var outbound model.OutboundTraffics

			err = tx.Model(&model.OutboundTraffics{}).Where("tag = ?", traffic.Tag).
				FirstOrCreate(&outbound).Error
			if err != nil {
				return err
			}

			outbound.Tag = traffic.Tag
			outbound.Up = outbound.Up + traffic.Up
			outbound.Down = outbound.Down + traffic.Down
			outbound.Total = outbound.Up + outbound.Down

			err = tx.Save(&outbound).Error
			if err != nil {
				return err
			}
		}
	}
	return nil
}

func (s *OutboundService) GetOutboundsTraffic() ([]*model.OutboundTraffics, error) {
	db := database.GetDB()
	var traffics []*model.OutboundTraffics

	err := db.Model(model.OutboundTraffics{}).Find(&traffics).Error
	if err != nil {
		logger.Warning("Error retrieving OutboundTraffics: ", err)
		return nil, err
	}

	return traffics, nil
}

func (s *OutboundService) ResetOutboundTraffic(tag string) error {
	db := database.GetDB()

	whereText := "tag "
	if tag == "-alltags-" {
		whereText += " <> ?"
	} else {
		whereText += " = ?"
	}

	result := db.Model(model.OutboundTraffics{}).
		Where(whereText, tag).
		Updates(map[string]any{"up": 0, "down": 0, "total": 0})

	err := result.Error
	if err != nil {
		return err
	}

	return nil
}

// TestOutboundResult represents the result of testing an outbound
type TestOutboundResult struct {
	Category    string `json:"category,omitempty"`
	RetryAfter  int    `json:"retryAfter,omitempty"`
	ConnectMS   int64  `json:"connectMs"`
	FirstByteMS int64  `json:"firstByteMs"`
	Bytes       int64  `json:"bytes"`
	ElapsedMS   int64  `json:"elapsedMs"`
	Capped      bool   `json:"capped,omitempty"`
	Split       bool   `json:"split,omitempty"`
	Success     bool   `json:"success"`
	Delay       int64  `json:"delay"` // Delay in milliseconds
	Error       string `json:"error,omitempty"`
	StatusCode  int    `json:"statusCode,omitempty"`
	IP          string `json:"ip,omitempty"`      // the address the world sees behind this outbound
	Country     string `json:"country,omitempty"` // two-letter code
}

// egressURL answers with the caller's address and country as "key=value" lines.
const egressURL = "https://cloudflare.com/cdn-cgi/trace"

// lookupEgress asks through the tested proxy where its traffic leaves from. It is extra
// information only: any failure leaves both empty.
func lookupEgress(ctx context.Context, proxyPort int, lookupURL string) (ip, country string) {
	client := &http.Client{
		Timeout:   5 * time.Second,
		Transport: &http.Transport{Proxy: http.ProxyURL(&url.URL{Scheme: "socks5", Host: fmt.Sprintf("127.0.0.1:%d", proxyPort)}), DisableKeepAlives: true},
	}
	client.Transport = externalTransport(client.Transport)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, lookupURL, nil)
	if err != nil {
		return "", ""
	}
	resp, err := client.Do(req)
	if err != nil {
		return "", ""
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 4096))
	if err != nil || resp.StatusCode != http.StatusOK {
		return "", ""
	}
	return parseEgress(string(body))
}

func parseEgress(body string) (ip, country string) {
	for _, line := range strings.Split(body, "\n") {
		key, value, _ := strings.Cut(strings.TrimSpace(line), "=")
		switch {
		case key == "ip" && net.ParseIP(value) != nil:
			ip = value
		case key == "loc" && len(value) == 2 && value != "XX":
			country = value
		}
	}
	return ip, country
}

// TestOutbound tests an outbound by creating a temporary xray instance and measuring response time.
// allOutboundsJSON must be a JSON array of all outbounds; they are copied into the test config unchanged.
// Only the test inbound and a route rule (to the tested outbound tag) are added.
func (s *OutboundService) TestOutbound(outboundJSON string, testURL string, allOutboundsJSON string) (*TestOutboundResult, error) {
	return s.ProbeOutbound(context.Background(), outboundJSON, testURL, allOutboundsJSON, "full"), nil
}

// ProbeOutbound shares a bounded pool across tabs. Cancellation stops pending network I/O.
func (s *OutboundService) ProbeOutbound(ctx context.Context, outboundJSON, testURL, allOutboundsJSON, mode string) *TestOutboundResult {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	select {
	case testSemaphore <- struct{}{}:
		defer func() { <-testSemaphore }()
	default:
		return probeFailure("busy")
	}
	if ctx.Err() != nil {
		return probeFailure(probeCause(ctx.Err(), "tcp"))
	}
	if mode == "tcp" {
		return s.testOutboundTCP(ctx, outboundJSON)
	}
	if testURL == "" {
		testURL = "https://www.google.com/generate_204"
	}
	if mode == "upload" && testURL == "https://www.google.com/generate_204" {
		return probeFailure("config")
	}
	var testOutbound map[string]any
	if json.Unmarshal([]byte(outboundJSON), &testOutbound) != nil {
		return probeFailure("config")
	}
	outboundTag, _ := testOutbound["tag"].(string)
	if outboundTag == "" || outboundTag == "blocked" || testOutbound["protocol"] == "blackhole" {
		return probeFailure("config")
	}
	var allOutbounds []any
	if allOutboundsJSON != "" && json.Unmarshal([]byte(allOutboundsJSON), &allOutbounds) != nil {
		return probeFailure("config")
	}
	if len(allOutbounds) == 0 {
		allOutbounds = []any{testOutbound}
	} else {
		// Avoid testing a different route or a default fallback under a stale tag.
		matches := 0
		for i, item := range allOutbounds {
			if ob, ok := item.(map[string]any); ok && ob["tag"] == outboundTag {
				allOutbounds[i] = testOutbound
				matches++
			}
		}
		if matches != 1 {
			return probeFailure("config")
		}
	}
	testPort, err := findAvailablePort()
	if err != nil {
		return probeFailure("core")
	}
	// Copy all outbounds as-is, add only test inbound and route rule
	testConfig := s.createTestConfig(outboundTag, allOutbounds, testPort)
	out, _ := panelOpenVPN.TransformProbe(json.RawMessage(testConfig.OutboundConfigs))
	testConfig.OutboundConfigs = json_util.RawMessage(out)

	// Use a temporary config file so the main config.json is never overwritten
	testConfigPath, err := createTestConfigPath()
	if err != nil {
		return probeFailure("core")
	}
	defer os.Remove(testConfigPath)
	testProcess := xray.NewTestProcess(testConfig, testConfigPath)
	if err := testProcess.Start(); err != nil {
		return probeFailure("core")
	}
	// Stop is promoted from the embedded process. Keep the finalizable
	// wrapper alive too, or GC can tear down a busy test tunnel.
	defer runtime.KeepAlive(testProcess)
	defer testProcess.Stop()
	if err := waitForPort(ctx, testPort, 3*time.Second); err != nil || !testProcess.IsRunning() {
		return probeFailure(probeCause(ctx.Err(), "core"))
	}
	proxy := &url.URL{Scheme: "socks5", Host: fmt.Sprintf("127.0.0.1:%d", testPort)}
	tr := &http.Transport{Proxy: http.ProxyURL(proxy), DisableCompression: true,
		DialContext: (&net.Dialer{Timeout: 5 * time.Second}).DialContext, MaxIdleConns: 1, IdleConnTimeout: 10 * time.Second}
	defer tr.CloseIdleConnections()
	result := measureOutbound(ctx, tr, testURL, mode)
	result.Split = isSplitOutbound(testOutbound)
	if result.Success && mode != "upload" && mode != "download" {
		result.IP, result.Country = lookupEgress(ctx, testPort, egressURL)
	}
	return result
}

// createTestConfig creates a test config by copying all outbounds unchanged and adding
// only the test inbound (SOCKS) and a route rule that sends traffic to the given outbound tag.
func (s *OutboundService) createTestConfig(outboundTag string, allOutbounds []any, testPort int) *xray.Config {
	// Test inbound (SOCKS proxy) - only addition to inbounds
	testInbound := xray.InboundConfig{
		Tag:      "test-inbound",
		Listen:   json_util.RawMessage(`"127.0.0.1"`),
		Port:     testPort,
		Protocol: "socks",
		Settings: json_util.RawMessage(`{"auth":"noauth","udp":true}`),
	}

	// Outbounds: copy all, but set noKernelTun=true for WireGuard outbounds
	processedOutbounds := make([]any, len(allOutbounds))
	for i, ob := range allOutbounds {
		outbound, ok := ob.(map[string]any)
		if !ok {
			processedOutbounds[i] = ob
			continue
		}
		if protocol, ok := outbound["protocol"].(string); ok && protocol == "wireguard" {
			// Set noKernelTun to true for WireGuard outbounds
			if settings, ok := outbound["settings"].(map[string]any); ok {
				settings["noKernelTun"] = true
			} else {
				// Create settings if it doesn't exist
				outbound["settings"] = map[string]any{
					"noKernelTun": true,
				}
			}
		}
		// the temporary core would otherwise dial in as a second bridge and take live traffic
		if settings, ok := outbound["settings"].(map[string]any); ok {
			delete(settings, "reverse")
		}
		processedOutbounds[i] = outbound
	}
	outboundsJSON, _ := json.Marshal(processedOutbounds)
	outboundsJSON = xraycompat.Outbounds(outboundsJSON)

	// Create routing rule to route all traffic through test outbound
	routingRules := []map[string]any{
		{
			"type":        "field",
			"outboundTag": outboundTag,
			"network":     "tcp,udp",
		},
	}

	routingJSON, _ := json.Marshal(map[string]any{
		"domainStrategy": "AsIs",
		"rules":          routingRules,
	})

	// Disable logging for test process to avoid creating orphaned log files
	logConfig := map[string]any{
		"loglevel": "warning",
		"access":   "none",
		"error":    "none",
		"dnsLog":   false,
	}
	logJSON, _ := json.Marshal(logConfig)

	// Create minimal config
	cfg := &xray.Config{
		LogConfig: json_util.RawMessage(logJSON),
		InboundConfigs: []xray.InboundConfig{
			testInbound,
		},
		OutboundConfigs: json_util.RawMessage(string(outboundsJSON)),
		RouterConfig:    json_util.RawMessage(string(routingJSON)),
		Policy:          json_util.RawMessage(`{}`),
		Stats:           json_util.RawMessage(`{}`),
	}

	return cfg
}

// waitForPort polls until the given TCP port is accepting connections or the timeout expires.
func waitForPort(ctx context.Context, port int, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	for ctx.Err() == nil && time.Now().Before(deadline) {
		conn, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", port), 100*time.Millisecond)
		if err == nil {
			conn.Close()
			return nil
		}
		time.Sleep(50 * time.Millisecond)
	}
	return fmt.Errorf("port %d not ready after %v", port, timeout)
}

// findAvailablePort finds an available port for testing
func findAvailablePort() (int, error) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return 0, err
	}
	defer listener.Close()

	addr := listener.Addr().(*net.TCPAddr)
	return addr.Port, nil
}

// createTestConfigPath returns a unique path for a temporary xray config file in the bin folder.
// The temp file is created and closed so the path is reserved; Start() will overwrite it.
func createTestConfigPath() (string, error) {
	tmpFile, err := os.CreateTemp(config.GetBinFolderPath(), "xray_test_*.json")
	if err != nil {
		return "", err
	}
	path := tmpFile.Name()
	if err := tmpFile.Close(); err != nil {
		os.Remove(path)
		return "", err
	}
	return path, nil
}
