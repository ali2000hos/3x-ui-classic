package service

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"io"
	"net/http"
	"net/http/httptrace"
	"net/url"
	"strconv"
	"sync/atomic"
	"time"

	"github.com/mhsanaei/3x-ui/v2/internal/probecause"
)

const probeBytes = 64 << 10

// Never return the raw transport error. It may contain a private path, credentials or an IP.
func probeFailure(cause string) *TestOutboundResult {
	r := &TestOutboundResult{Category: cause, Error: cause, RetryAfter: 5}
	switch cause {
	case "cancelled":
		r.RetryAfter = 0
	case "busy":
		r.RetryAfter = 2
	case "dns", "timeout", "core", "tls":
		r.RetryAfter = 15
	case "certificate", "auth", "config", "policy", "rate_limit":
		r.RetryAfter = 60
	}
	return r
}

func probeCause(err error, stage string) string {
	if errors.Is(err, ErrCustomGeoSSRFBlocked) {
		return "policy"
	}
	return probecause.Classify(err, stage)
}

func isSplitOutbound(ob map[string]any) bool {
	stream, _ := ob["streamSettings"].(map[string]any)
	if stream["network"] != "xhttp" && stream["network"] != "splithttp" {
		return false
	}
	for _, key := range []string{"xhttpSettings", "splithttpSettings"} {
		x, _ := stream[key].(map[string]any)
		extra, _ := x["extra"].(map[string]any)
		if x["downloadSettings"] != nil || extra["downloadSettings"] != nil {
			return true
		}
	}
	return false
}

func probeHTTPFailure(resp *http.Response) *TestOutboundResult {
	switch resp.StatusCode {
	case http.StatusUnauthorized, http.StatusProxyAuthRequired:
		return probeFailure("auth")
	case http.StatusForbidden:
		return probeFailure("policy")
	case http.StatusRequestTimeout, http.StatusGatewayTimeout:
		return probeFailure("timeout")
	case http.StatusTooManyRequests:
		r := probeFailure("rate_limit")
		retry := resp.Header.Get("Retry-After")
		seconds, err := strconv.Atoi(retry)
		if err != nil {
			if at, err := http.ParseTime(retry); err == nil {
				seconds = int(time.Until(at).Seconds()) + 1
			}
		}
		if seconds > 0 {
			r.RetryAfter = min(seconds, 86400)
		}
		return r
	}
	return probeFailure("http")
}

// The outer client sees the SOCKS route becoming usable, not its individual inner handshakes.
// Upload measures writes with a 2xx reply; no claim is made about remote storage.
func measureOutbound(ctx context.Context, tr *http.Transport, target, mode string) *TestOutboundResult {
	u, err := url.Parse(target)
	if err != nil || u.Hostname() == "" || u.User != nil || (u.Scheme != "http" && u.Scheme != "https") {
		return probeFailure("config")
	}
	client := &http.Client{Timeout: 10 * time.Second, Transport: externalTransport(tr)}
	method := http.MethodGet
	var body io.Reader
	if mode == "upload" || mode == "download" {
		// In particular, never replay a POST at a redirect destination.
		client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
		if mode == "upload" {
			method = http.MethodPost
			payload := make([]byte, probeBytes)
			rand.Read(payload)
			body = bytes.NewReader(payload)
		}
	} else {
		// Retain the original warm HTTP delay measurement, with bounded response bodies.
		warm := measureRequest(ctx, client, target, method, nil, "warm")
		if !warm.Success {
			return warm
		}
	}
	return measureRequest(ctx, client, target, method, body, mode)
}

func measureRequest(ctx context.Context, client *http.Client, target, method string, body io.Reader, mode string) (result *TestOutboundResult) {
	req, err := http.NewRequestWithContext(ctx, method, target, body)
	if err != nil {
		return probeFailure("config")
	}
	if mode == "upload" {
		req.Header.Set("Content-Type", "application/octet-stream")
	}
	start := time.Now()
	var connect, first atomic.Int64
	var handshake, wrote atomic.Bool
	trace := &httptrace.ClientTrace{
		TLSHandshakeStart:    func() { handshake.Store(true) },
		GotConn:              func(httptrace.GotConnInfo) { connect.Store(int64(time.Since(start))) },
		WroteRequest:         func(info httptrace.WroteRequestInfo) { wrote.Store(info.Err == nil) },
		GotFirstResponseByte: func() { first.Store(int64(time.Since(start))) },
	}
	resp, err := client.Do(req.WithContext(httptrace.WithClientTrace(ctx, trace)))
	headerDelay := time.Since(start)
	defer func() {
		result.Delay = headerDelay.Milliseconds()
		result.ConnectMS = time.Duration(connect.Load()).Milliseconds()
		result.FirstByteMS = time.Duration(first.Load()).Milliseconds()
		result.ElapsedMS = time.Since(start).Milliseconds()
		if resp != nil {
			result.StatusCode = resp.StatusCode
		}
	}()
	if err != nil {
		stage := "tcp"
		switch {
		case wrote.Load():
			stage = "receive"
		case connect.Load() != 0:
			stage = "send"
		case handshake.Load():
			stage = "tls"
		}
		return probeFailure(probeCause(err, stage))
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return probeHTTPFailure(resp)
	}
	if mode == "upload" && !wrote.Load() {
		return probeFailure("send")
	}
	n, err := io.Copy(io.Discard, io.LimitReader(resp.Body, probeBytes))
	result = &TestOutboundResult{Success: true}
	if err != nil || mode == "download" && n == 0 {
		result = probeFailure(probeCause(err, "receive"))
	}
	switch mode {
	case "upload":
		result.Bytes = probeBytes
	case "download":
		result.Bytes = n
		result.Capped = n == probeBytes && resp.ContentLength != probeBytes
	}
	return result
}
