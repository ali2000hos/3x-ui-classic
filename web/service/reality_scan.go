package service

import (
	"cmp"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"
)

// The scanner answers "can this site be a REALITY target?": TLS 1.3 with X25519,
// HTTP/2 and a certificate that is trusted for the name. It only reaches public
// addresses and keeps every run small.
const (
	realityScanMax     = 256
	realityScanWorkers = 16
	realityScanTimeout = 5 * time.Second
)

var realityScanDefaults = []string{
	"www.amazon.com", "aws.amazon.com", "www.oracle.com", "www.nvidia.com",
	"www.amd.com", "www.intel.com", "www.tesla.com", "www.sony.com",
}

type RealityScanResult struct {
	Target      string   `json:"target"`
	Feasible    bool     `json:"feasible"`
	ServerNames []string `json:"serverNames"`
	LatencyMs   int64    `json:"latencyMs"`
	// DER bytes of the presented chain; ML-DSA-65 needs at least 3500 to fit its signature
	CertChainBytes int    `json:"certChainBytes"`
	Reason         string `json:"reason"`
	private        bool   // the address is one the scanner does not reach
}

// scanBlocked keeps the scanner off the host and its private networks. Tests replace it.
var scanBlocked = isBlockedIP

// scanRoots is nil for the system trust store. Tests replace it.
var scanRoots *x509.CertPool

type realityScanTask struct {
	host, port string
	fromCIDR   bool
	sni        string // empty: the host, when that is a name
}

// realityScanTasks expands "host", "host:port", "ip" and "cidr" entries.
func realityScanTasks(list string) ([]realityScanTask, error) {
	entries := strings.FieldsFunc(list, func(r rune) bool { return r == ',' || r == ' ' || r == '\n' || r == '\t' })
	if len(entries) == 0 {
		entries = realityScanDefaults
	}
	var tasks []realityScanTask
	for _, entry := range entries {
		if strings.Contains(entry, "/") {
			ip, network, err := net.ParseCIDR(entry)
			if err != nil {
				return nil, err
			}
			for ip = ip.Mask(network.Mask); network.Contains(ip) && len(tasks) <= realityScanMax; nextIP(ip) {
				tasks = append(tasks, realityScanTask{host: ip.String(), port: "443", fromCIDR: true})
			}
		} else {
			host, port, err := net.SplitHostPort(entry)
			if err != nil {
				host, port = strings.Trim(entry, "[]"), "443"
			}
			tasks = append(tasks, realityScanTask{host: host, port: port})
		}
		if len(tasks) > realityScanMax {
			return nil, errors.New("too many targets: at most 256 per scan")
		}
	}
	return tasks, nil
}

func nextIP(ip net.IP) {
	for i := len(ip) - 1; i >= 0; i-- {
		ip[i]++
		if ip[i] != 0 {
			return
		}
	}
}

// ScanReality probes the targets, usable ones first and the fastest of those on top.
func ScanReality(ctx context.Context, list string) ([]*RealityScanResult, error) {
	tasks, err := realityScanTasks(list)
	if err != nil {
		return nil, err
	}
	results := make([]*RealityScanResult, len(tasks))
	slots := make(chan struct{}, realityScanWorkers)
	var wg sync.WaitGroup
	for i, task := range tasks {
		slots <- struct{}{}
		wg.Add(1)
		go func() {
			defer func() { <-slots; wg.Done() }()
			results[i] = probeReality(ctx, task)
		}()
	}
	wg.Wait()
	results = slices.DeleteFunc(results, func(r *RealityScanResult) bool { return r == nil })
	slices.SortStableFunc(results, func(a, b *RealityScanResult) int {
		if a.Feasible != b.Feasible {
			if a.Feasible {
				return -1
			}
			return 1
		}
		return cmp.Compare(a.LatencyMs, b.LatencyMs)
	})
	return results, nil
}

// probeReality returns nil for a CIDR address where nothing speaks TLS.
func probeReality(ctx context.Context, task realityScanTask) *RealityScanResult {
	ctx, cancel := context.WithTimeout(ctx, realityScanTimeout)
	defer cancel()
	result := &RealityScanResult{Target: net.JoinHostPort(task.host, task.port)}
	sni := cmp.Or(task.sni, task.host)
	if net.ParseIP(sni) != nil {
		sni = ""
	}
	// the address is checked after name resolution, on the socket being connected
	dialer := &net.Dialer{Control: func(_, address string, _ syscall.RawConn) error {
		host, _, err := net.SplitHostPort(address)
		if ip := net.ParseIP(host); err != nil || ip == nil || scanBlocked(ip) {
			result.private = true
			return errors.New("private and local addresses are not scanned")
		}
		return nil
	}}
	start := time.Now()
	conn, err := (&tls.Dialer{NetDialer: dialer, Config: &tls.Config{
		ServerName:         sni,
		InsecureSkipVerify: true, // verified below, to report why
		NextProtos:         []string{"h2", "http/1.1"},
		// what a browser offers: a site that then asks for another curve breaks REALITY
		CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.X25519, tls.CurveP256, tls.CurveP384},
	}}).DialContext(ctx, "tcp", result.Target)
	if err != nil {
		if task.fromCIDR {
			return nil
		}
		result.Reason = err.Error()
		return result
	}
	defer conn.Close()
	result.LatencyMs = time.Since(start).Milliseconds()
	state := conn.(*tls.Conn).ConnectionState()
	if len(state.PeerCertificates) == 0 {
		result.Reason = "no certificate"
		return result
	}
	leaf := state.PeerCertificates[0]
	for _, cert := range state.PeerCertificates {
		result.CertChainBytes += len(cert.Raw)
	}
	for _, name := range leaf.DNSNames {
		if !strings.HasPrefix(name, "*.") {
			result.ServerNames = append(result.ServerNames, name)
		}
	}
	// for a bare address the certificate tells which name to use
	name := sni
	if name == "" && len(result.ServerNames) > 0 {
		name = result.ServerNames[0]
	}
	options := x509.VerifyOptions{DNSName: name, Roots: scanRoots, Intermediates: x509.NewCertPool()}
	for _, cert := range state.PeerCertificates[1:] {
		options.Intermediates.AddCert(cert)
	}
	_, certErr := leaf.Verify(options)
	switch {
	case state.Version != tls.VersionTLS13:
		result.Reason = "no TLS 1.3"
	case state.NegotiatedProtocol != "h2":
		result.Reason = "no HTTP/2"
	case state.HelloRetryRequest:
		result.Reason = "asks for a second handshake message (HelloRetryRequest), REALITY clients fail"
	case state.CurveID != tls.X25519 && state.CurveID != tls.X25519MLKEM768:
		result.Reason = "no X25519 key exchange"
	case name == "":
		result.Reason = "no usable name in the certificate"
	case certErr != nil:
		result.Reason = certErr.Error()
	default:
		result.Feasible = true
		if sni == "" {
			result.ServerNames = []string{name}
		} else {
			result.ServerNames = []string{sni}
		}
	}
	return result
}
