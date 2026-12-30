package service

import (
	"context"
	"crypto/rand"
	"crypto/sha1"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"github.com/mhsanaei/3x-ui/v2/mtproto"
	"github.com/mhsanaei/3x-ui/v2/tuic"
	"io"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/mhsanaei/3x-ui/v2/database"
	"github.com/mhsanaei/3x-ui/v2/database/model"
	"github.com/mhsanaei/3x-ui/v2/xray"
)

type healthStream struct {
	Network, Security string
	TLSSettings       struct {
		ServerName string
		ALPN       []string
	}
	WSSettings, XHTTPSettings, SplitHTTPSettings struct {
		Path, Host string
		Headers    struct{ Host string }
	}
	GRPCSettings struct{ ServiceName string }
}

func transportCheck(in *model.Inbound) (healthStream, error) {
	var s healthStream
	if err := validateResolvers(in.StreamSettings); err != nil {
		return s, err
	}
	if in.Port < 0 || in.Port > 65535 {
		return s, errors.New("port outside 0–65535")
	}
	if strings.TrimSpace(in.StreamSettings) != "" && json.Unmarshal([]byte(in.StreamSettings), &s) != nil {
		return s, errors.New("invalid transport JSON")
	}
	if s.Network == "" {
		s.Network = "tcp"
	}
	if s.Network == "splithttp" {
		s.Network = "xhttp"
		s.XHTTPSettings = s.SplitHTTPSettings
	}
	if s.Network == "xhttp" {
		var stream map[string]any
		if json.Unmarshal([]byte(in.StreamSettings), &stream) != nil {
			return s, errors.New("invalid XHTTP settings")
		}
		if err := NormalizeXHTTPDownload(stream); err != nil {
			return s, err
		}
	}
	if strings.ContainsAny(s.TLSSettings.ServerName+s.WSSettings.Host+s.XHTTPSettings.Host+s.GRPCSettings.ServiceName, "\r\n\x00") {
		return s, errors.New("invalid server or service name")
	}
	for _, path := range []string{s.WSSettings.Path, s.XHTTPSettings.Path} {
		if strings.ContainsAny(path, "\r\n\x00") {
			return s, errors.New("invalid transport path")
		}
	}
	if s.Security == "tls" && len(s.TLSSettings.ALPN) > 0 {
		switch s.Network {
		case "ws", "httpupgrade":
			if !slices.Contains(s.TLSSettings.ALPN, "http/1.1") {
				return s, errors.New("WebSocket / HTTP Upgrade requires http/1.1 in TLS ALPN")
			}
		case "grpc":
			if !slices.Contains(s.TLSSettings.ALPN, "h2") {
				return s, errors.New("gRPC requires h2 in TLS ALPN")
			}
		}
	}
	if s.Security == "reality" && (s.Network == "ws" || s.Network == "httpupgrade") {
		return s, errors.New("WebSocket / HTTP Upgrade cannot use REALITY")
	}
	if s.Security == "reality" && in.Protocol == model.VMESS {
		return s, errors.New("VMess cannot use REALITY: share links have no fields for it")
	}
	return s, nil
}

type HealthStep struct{ Check, State, Detail string }

func localEndpoint(listen string, port int) string {
	if port < 1 || port > 65535 {
		return ""
	}
	ip := net.ParseIP(strings.Trim(listen, "[]"))
	if listen == "" || (ip != nil && ip.IsUnspecified()) {
		ip = net.IPv4(127, 0, 0, 1)
		if strings.Contains(listen, ":") {
			ip = net.IPv6loopback
		}
	}
	if ip == nil {
		return ""
	}
	if !ip.IsLoopback() {
		local, _ := net.InterfaceAddrs()
		if !slices.ContainsFunc(local, func(a net.Addr) bool { n, ok := a.(*net.IPNet); return ok && n.IP.Equal(ip) }) {
			return ""
		}
	}
	return net.JoinHostPort(ip.String(), strconv.Itoa(port))
}
func InboundHealth(ctx context.Context, in *model.Inbound) []HealthStep {
	var steps []HealthStep
	add := func(k, state, detail string) { steps = append(steps, HealthStep{k, state, detail}) }
	s, err := transportCheck(in)
	if err != nil {
		add("Config", "fail", err.Error())
		return steps
	}
	add("Config", "ok", string(in.Protocol)+" / "+s.Network)
	if !in.Enable {
		add("Listener", "skip", "Disabled")
		return steps
	}
	ctx, cancel := context.WithTimeout(ctx, 7*time.Second)
	defer cancel()
	name := s.TLSSettings.ServerName
	host, path := s.WSSettings.Host, s.WSSettings.Path
	if host == "" {
		host = s.WSSettings.Headers.Host
	}
	if s.Network == "xhttp" {
		host, path = s.XHTTPSettings.Host, s.XHTTPSettings.Path
	}
	if s.Network != "ws" && s.Network != "xhttp" {
		host, path = "", ""
	}
	if name == "" {
		name = host
	}
	if h, _, e := net.SplitHostPort(name); e == nil {
		name = h
	}
	if name != "" && net.ParseIP(name) == nil {
		dns, stop := context.WithTimeout(ctx, 1500*time.Millisecond)
		ips, e := net.DefaultResolver.LookupIPAddr(dns, name)
		stop()
		if e != nil || len(ips) == 0 {
			add("DNS", "fail", "No answer")
		} else {
			add("DNS", "ok", strconv.Itoa(len(ips))+" address(es)")
		}
	} else {
		add("DNS", "skip", "No hostname")
	}
	target := localEndpoint(in.Listen, in.Port)
	if target == "" || inboundTransports(in)&transportTCP == 0 {
		add("TCP", "skip", "No local TCP listener")
		return steps
	}
	d := net.Dialer{Timeout: 2 * time.Second}
	conn, e := d.DialContext(ctx, "tcp", target)
	if e != nil {
		add("TCP", "fail", "Local port unreachable")
		return steps
	}
	defer conn.Close()
	add("TCP", "ok", "Local port reachable")
	if s.Security == "reality" {
		add("REALITY", "skip", "Requires a configured client")
		return steps
	}
	if name == "" {
		name, _, _ = net.SplitHostPort(target)
	}
	if host == "" {
		host = name
	}
	scheme := "http"
	if s.Security == "tls" {
		scheme = "https"
		protocols := []string{"h2", "http/1.1"}
		if s.Network == "ws" {
			protocols = []string{"http/1.1"}
		}
		secure := tls.Client(conn, &tls.Config{ServerName: name, NextProtos: protocols, MinVersion: tls.VersionTLS12})
		if err := secure.HandshakeContext(ctx); err != nil {
			var bad *tls.CertificateVerificationError
			if errors.As(err, &bad) {
				add("TLS", "fail", "Certificate chain, date or hostname invalid")
			} else {
				add("TLS", "fail", "Handshake failed")
			}
			return steps
		}
		st := secure.ConnectionState()
		add("TLS", "ok", "Verified · "+st.PeerCertificates[0].NotAfter.UTC().Format("2006-01-02")+" UTC · "+st.NegotiatedProtocol)
		secure.Close()
	}
	if s.Network != "ws" && s.Network != "xhttp" && s.Network != "grpc" {
		return steps
	}
	if s.Network == "grpc" {
		if scheme == "http" {
			add("gRPC", "skip", "Cleartext HTTP/2 needs a client")
			return steps
		}
		path = "/" + strings.Trim(s.GRPCSettings.ServiceName, "/") + "/Tun"
	}
	method := "GET"
	if s.Network == "grpc" {
		method = "POST"
	}
	path, query, _ := strings.Cut(path, "?")
	endpoint := url.URL{Scheme: scheme, Host: target, Path: "/" + strings.TrimLeft(path, "/"), RawQuery: query}
	req, e := http.NewRequestWithContext(ctx, method, endpoint.String(), nil)
	if e != nil {
		add(s.Network, "fail", "Invalid request")
		return steps
	}
	req.Host = host
	var key string
	if s.Network == "ws" {
		var nonce [16]byte
		rand.Read(nonce[:])
		key = base64.StdEncoding.EncodeToString(nonce[:])
		req.Header.Set("Connection", "Upgrade")
		req.Header.Set("Upgrade", "websocket")
		req.Header.Set("Sec-WebSocket-Key", key)
		req.Header.Set("Sec-WebSocket-Version", "13")
	}
	if s.Network == "grpc" {
		req.Header.Set("Content-Type", "application/grpc")
		req.Header.Set("TE", "trailers")
	}
	tr := &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) { return d.DialContext(ctx, "tcp", target) }, TLSClientConfig: &tls.Config{ServerName: name, MinVersion: tls.VersionTLS12}, ForceAttemptHTTP2: s.Network != "ws", DisableKeepAlives: true, MaxResponseHeaderBytes: 16384}
	defer tr.CloseIdleConnections()
	res, e := tr.RoundTrip(req)
	if e != nil {
		add(s.Network, "fail", "No HTTP response")
		return steps
	}
	defer res.Body.Close()
	add(strings.ToUpper(scheme), "ok", res.Proto+" "+strconv.Itoa(res.StatusCode))
	switch s.Network {
	case "ws":
		digest := sha1.Sum([]byte(key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"))
		if res.StatusCode == 101 && strings.EqualFold(res.Header.Get("Connection"), "Upgrade") && strings.EqualFold(res.Header.Get("Upgrade"), "websocket") && res.Header.Get("Sec-WebSocket-Accept") == base64.StdEncoding.EncodeToString(digest[:]) {
			add("WS", "ok", "WebSocket upgrade verified")
		} else {
			add("WS", "fail", "Invalid WebSocket upgrade")
		}
	case "grpc":
		if res.ProtoMajor == 2 && res.StatusCode == 200 && strings.HasPrefix(res.Header.Get("Content-Type"), "application/grpc") {
			add("gRPC", "partial", "HTTP/2 gRPC headers only")
		} else {
			add("gRPC", "fail", "No gRPC response")
		}
	case "xhttp":
		add("XHTTP", "partial", "HTTP response only, no session verified")
	}
	return steps
}

func SubscriptionHealth(ctx context.Context, in *model.Inbound) HealthStep {
	step := HealthStep{"Subscription", "skip", "No subscription assigned"}
	var data struct{ Clients []struct{ SubID string } }
	if json.Unmarshal([]byte(in.Settings), &data) != nil || !slices.ContainsFunc(data.Clients, func(c struct{ SubID string }) bool { return c.SubID != "" }) {
		return step
	}
	var s SettingService
	enabled, err := s.GetSubEnable()
	if err != nil || !enabled {
		return HealthStep{"Subscription", "skip", "Service disabled"}
	}
	listen, _ := s.GetSubListen()
	port, _ := s.GetSubPort()
	target := localEndpoint(listen, port)
	if target == "" {
		return HealthStep{"Subscription", "skip", "Non-local listener"}
	}
	d := net.Dialer{Timeout: time.Second}
	conn, err := d.DialContext(ctx, "tcp", target)
	if err != nil {
		return HealthStep{"Subscription", "fail", "Local port unavailable"}
	}
	conn.Close()
	return HealthStep{"Subscription", "partial", "Assigned · TCP only, no client fetch"}
}

// ProtocolEvidence reports only evidence available without impersonating a client.
func ProtocolEvidence(ctx context.Context, in *model.Inbound) HealthStep {
	protocol := string(in.Protocol)
	result := func(state, detail string) HealthStep { return HealthStep{protocol, state, detail} }
	if !in.Enable {
		return result("skip", "Disabled")
	}
	switch in.Protocol {
	case model.SingBox:
		for _, flow := range SingFlows(in.UserId) {
			if flow.Inbound == in.Id {
				return HealthStep{"sing-box", "local", "Authenticated local API responded. Flow count does not verify end-to-end reachability."}
			}
		}
		return HealthStep{"sing-box", "fail", "No recent local API response"}
	case model.Mieru:
		if m, err := Cores(); err == nil {
			if _, err = m.MieruStats(ctx, in.Id); err == nil {
				return result("local", "Mieru reports running over the private management socket. No end-to-end transfer tested.")
			}
		}
		return result("fail", "Mieru server unavailable")
	case model.TrustTunnel:
		return trustHealth(ctx, in)
	case model.MTProto:
		m, e := Cores()
		if e != nil {
			return result("fail", "Core Manager unavailable")
		}
		path, e := m.TelegramBinary()
		if e != nil {
			return result("fail", "Telemt unavailable or verification failed")
		}
		if path == "" {
			return result("skip", "Telemt is not active: it may still be installing (see the panel log), or turn it on in Core Manager")
		}
		if !mtproto.Default.Ready(in.Id) {
			return result("fail", "Telemt API unavailable. Check enabled clients and listener.")
		}
		for _, n := range mtproto.Default.Counts(in.Id) {
			if n > 0 {
				return result("observed", "Telemt reported authenticated connections at last sample")
			}
		}
		return result("local", "Authenticated Telemt control API responded. Telegram DC transfer untested.")
	case model.TUIC:
		rows, up := tuic.GetManager().Sessions(in.Id, false)
		if !up {
			return result("fail", "Native TUIC server not running")
		}
		if len(rows) > 0 {
			return result("observed", "Authenticated QUIC connection present")
		}
		return result("local", "QUIC server running, no authenticated sessions")
	case model.Mixed, "socks":
		st, err := transportCheck(in)
		if err != nil || st.Network != "tcp" || st.Security != "" && st.Security != "none" {
			return result("skip", "Requires a transport client")
		}
		target := localEndpoint(in.Listen, in.Port)
		if target == "" {
			return result("skip", "No local TCP endpoint")
		}
		d := net.Dialer{Timeout: time.Second}
		conn, err := d.DialContext(ctx, "tcp", target)
		if err != nil {
			return result("fail", "SOCKS listener unreachable")
		}
		defer conn.Close()
		conn.SetDeadline(time.Now().Add(time.Second))
		var answer [2]byte
		if _, e := conn.Write([]byte{5, 2, 0, 2}); e == nil {
			if _, e := io.ReadFull(conn, answer[:]); e == nil && answer[0] == 5 && (answer[1] == 0 || answer[1] == 2) {
				return result("verified", "SOCKS5 method negotiation succeeded. No destination requested.")
			}
		}
		return result("fail", "SOCKS5 negotiation failed")
	default:
		return result("skip", "Authenticated protocol check requires a compatible client. Transport evidence is shown separately.")
	}
}

// RecentTransfer uses the timestamp set on a positive traffic delta, never an IP or a port probe.
func RecentTransfer(in *model.Inbound) HealthStep {
	var last int64
	now := time.Now()
	err := database.GetDB().Model(&xray.ClientTraffic{}).Where("inbound_id = ?", in.Id).Select("COALESCE(MAX(last_online),0)").Scan(&last).Error
	if err != nil || last <= 0 || last > now.UnixMilli() || last < now.Add(-time.Minute).UnixMilli() {
		return HealthStep{"Client traffic", "skip", "No recent client data sample. This does not establish a failure."}
	}
	return HealthStep{"Client traffic", "observed", "Positive client byte delta recorded at " + time.UnixMilli(last).UTC().Format(time.RFC3339) + ". No end-to-end probe."}
}
