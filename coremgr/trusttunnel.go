package coremgr

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/pelletier/go-toml/v2"
)

const (
	TrustTunnelServer = "trusttunnel-server"
	TrustTunnelClient = "trusttunnel-client"
)

// A GOARM=5/6 build can run on CPUs without the ARMv7 client instruction set.
func trustArch() string {
	if runtime.GOARCH == "arm" {
		if info, ok := debug.ReadBuildInfo(); ok {
			for _, setting := range info.Settings {
				if setting.Key == "GOARM" && (setting.Value == "7" || setting.Value == "7,hardfloat") {
					return "armv7"
				}
			}
		}
	}
	return runtime.GOARCH
}

// Archive digests from GitHub Releases. Only the executable is unpacked.
func trustReleases(kind, platform, arch string) []Release {
	if platform != "linux" {
		return nil
	}
	cpu := map[string]string{"amd64": "x86_64", "arm64": "aarch64", "armv7": "armv7", "mips": "mips", "mipsle": "mipsel"}[arch]
	var releases []Release
	add := func(repo, prefix, exe, version string, digests map[string]string) {
		digest := digests[cpu]
		if digest == "" {
			return
		}
		base := prefix + "-" + version + "-linux-" + cpu
		releases = append(releases, Release{Version: version, SHA256: digest, URL: "https://github.com/TrustTunnel/" + repo + "/releases/download/" + version + "/" + base + ".tar.gz", Files: map[string]string{base + "/" + exe: "core"}})
	}
	switch kind {
	case TrustTunnelServer:
		add("TrustTunnel", "trusttunnel", "trusttunnel_endpoint", "v1.3.1", map[string]string{
			"x86_64":  "29fd330eafab37eb8ab668dcbd57aa8f99b46e26b268e5dc9b416a483fadca97",
			"aarch64": "b82795893d50ea1ffe92fe5712d14282a024e87ee968cca25afdc4cb0aae6238",
		})
	case TrustTunnelClient:
		add("TrustTunnelClient", "trusttunnel_client", "trusttunnel_client", "v1.3.0", map[string]string{
			"x86_64":  "99e764bb2c080f7a60c441b51ad75fa7ec00e6c8a80afe36030af37201ba32f7",
			"aarch64": "837ec64520d546cdf8e7a327614589f64dc6c4f30e408e3788de7bfaef05b52b",
			"armv7":   "19a0c479df4b2bce0ea3ea09777fc78be2918d0f7e8360279e1eee543284ac01",
			"mips":    "3c2526425bfd8ce33278e43edb7910a3e0e7c45ebec421eed01c1f999d5501bc",
			"mipsel":  "f80a998d49e978e68afbe622a5faea52aa7d8ff847f960d56a2e9b2a98918635",
		})
		add("TrustTunnelClient", "trusttunnel_client", "trusttunnel_client", "v1.1.12", map[string]string{
			"x86_64":  "75b7df59351e26462487464de5f3462153e00195f2d40677872fb93a5b44c488",
			"aarch64": "10402be7e715f35380e8bcf67e2d8f2ceb9fad81eef8274a472e3a085a0d5cc1",
		})
	}
	return releases
}

func init() {
	Register(Driver{Kind: TrustTunnelServer, Title: "TrustTunnel Server", Notice: "Linux amd64 / arm64. Configure users and certificates in TrustTunnel inbounds. Changes restart the listener. Local metrics report totals and session counts.",
		Releases: trustReleases(TrustTunnelServer, runtime.GOOS, runtime.GOARCH),
		Fields: []Field{
			{Key: "listen", Label: "Listen IP"}, {Key: "hostname", Label: "TLS hostname"}, {Key: "address", Label: "Advertised host:port"},
			{Key: "certificate", Label: "Certificate chain path"}, {Key: "privateKey", Label: "Private key path", Secret: true},
			{Key: "metricsPort", Label: "Local metrics port"}, {Key: "users", Label: "Credentials", Secret: true},
			{Key: "protocol", Label: "Transports", Options: []string{"http2", "both"}},
		},
		Validate: ValidateTrustTunnelServer, Prepare: prepareTrustServer, Proxy: func(Instance) bool { return false }, Ready: TrustTunnelReady})
	Register(Driver{Kind: TrustTunnelClient, Title: "TrustTunnel Client", Notice: "Local SOCKS5 · Linux amd64 / arm64 / ARMv7 VFPv3 / MIPS32r2 (both byte orders). Enter the endpoint host and port separately from its TLS name. TLS verification is mandatory.",
		Releases: trustReleases(TrustTunnelClient, runtime.GOOS, trustArch()),
		Fields: []Field{
			{Key: "hostname", Label: "TLS hostname", Hint: "vpn.example.org"},
			{Key: "address", Label: "Endpoint host:port", Hint: "vpn.example.org:443"},
			{Key: "username", Label: "Username", Secret: true},
			{Key: "password", Label: "Password", Secret: true},
			{Key: "protocol", Label: "Transport", Options: []string{"http2", "http3"}},
			{Key: "certificate", Label: "Optional trusted certificate", Hint: "PEM or base64 DER. Enter system to reset to system trust.", Secret: true},
		},
		Validate: func(i Instance) error { _, err := trustClient(i).validate(); return err }, Prepare: prepareTrustClient, Proxy: func(Instance) bool { return true }})
}

type TrustTunnelUser struct {
	MaxConnections int    `json:"maxConnections,omitempty"`
	Username       string `json:"username" toml:"username"`
	Password       string `json:"password" toml:"password"`
}

func trustAuth(name, password string) bool {
	return len(name) > 0 && len(name) <= 255 && utf8.ValidString(name) && !strings.Contains(name, ":") && !strings.ContainsFunc(name, unicode.IsControl) && strings.TrimSpace(name) == name && len(password) > 0 && len(password) <= 1024 && utf8.ValidString(password) && !strings.ContainsFunc(password, unicode.IsControl) && strings.TrimSpace(password) != ""
}

func trustHost(s string) bool {
	return validPaqetTarget(net.JoinHostPort(s, "443")) && !strings.HasSuffix(s, ".")
}

func checkTrustCert(c *x509.Certificate, hostname string) error {
	now := time.Now()
	if now.Before(c.NotBefore) || !now.Before(c.NotAfter) {
		return errors.New("TrustTunnel certificate is outside its validity period")
	}
	if err := c.VerifyHostname(hostname); err != nil {
		return errors.New("TrustTunnel certificate does not cover the hostname")
	}
	if len(c.ExtKeyUsage) > 0 {
		for _, v := range c.ExtKeyUsage {
			if v == x509.ExtKeyUsageAny || v == x509.ExtKeyUsageServerAuth {
				return nil
			}
		}
		return errors.New("TrustTunnel certificate is not valid for TLS servers")
	}
	return nil
}

// Valid checks the endpoint's credential parser and unsigned connection limit.
func (u TrustTunnelUser) Valid() bool {
	return trustAuth(u.Username, u.Password) && u.MaxConnections >= 0 && uint64(u.MaxConnections) <= 1<<32-1 &&
		!strings.ContainsAny(u.Username+u.Password, `"\`) && strings.TrimSpace(u.Password) == u.Password
}

func trustUsers(i Instance) ([]TrustTunnelUser, error) {
	var users []TrustTunnelUser
	if json.Unmarshal([]byte(i.Options["users"]), &users) != nil || users == nil || i.Enabled && len(users) == 0 {
		return nil, errors.New("TrustTunnel requires a credential list and at least one enabled account before start")
	}
	seen := map[string]bool{}
	for _, u := range users {
		if !u.Valid() || seen[u.Username] {
			return nil, errors.New("invalid or duplicate TrustTunnel account")
		}
		seen[u.Username] = true
	}
	return users, nil
}

func trustListen(i Instance) string {
	ip := i.Options["listen"]
	if ip == "" {
		return "0.0.0.0"
	}
	return ip
}

func ValidateTrustTunnelServer(i Instance) error {
	o := i.Options
	ip, e := netip.ParseAddr(trustListen(i))
	if e != nil || ip.Zone() != "" || ip.Is4In6() || ip.IsMulticast() || i.Port < 1 || i.Port > 65535 {
		return errors.New("invalid TrustTunnel listener")
	}
	if !trustHost(o["hostname"]) || o["address"] != "" && !validPaqetTarget(o["address"]) {
		return errors.New("invalid TrustTunnel advertised address or TLS name")
	}
	if p := o["protocol"]; p != "" && p != "http2" && p != "both" {
		return errors.New("invalid TrustTunnel listener protocol")
	}
	metrics, err := strconv.Atoi(o["metricsPort"])
	if err != nil || metrics < 1024 || metrics > 65535 || metrics == i.Port || strconv.Itoa(metrics) != o["metricsPort"] {
		return errors.New("choose a separate loopback metrics port (1024–65535)")
	}
	if _, err = trustUsers(i); err != nil {
		return err
	}
	for _, f := range []string{"certificate", "privateKey"} {
		path := o[f]
		if !filepath.IsAbs(path) || strings.ContainsFunc(path, unicode.IsControl) {
			return errors.New("TrustTunnel TLS files require absolute paths")
		}
		st, err := os.Stat(path)
		if err != nil || !st.Mode().IsRegular() || st.Size() > 2<<20 {
			return errors.New("TrustTunnel TLS files must be readable regular files under 2 MiB")
		}
	}
	pair, err := tls.LoadX509KeyPair(o["certificate"], o["privateKey"])
	if err != nil {
		return errors.New("invalid TrustTunnel certificate or mismatched private key")
	}
	cert, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		return errors.New("invalid TrustTunnel certificate")
	}
	return checkTrustCert(cert, o["hostname"])
}

func trustFile(dir, file string, data []byte) error {
	f, e := os.CreateTemp(dir, ".tt-*")
	if e != nil {
		return e
	}
	defer os.Remove(f.Name())
	_, e = f.Write(data)
	if err := f.Close(); e == nil {
		e = err
	}
	if e != nil {
		return e
	}
	return os.Rename(f.Name(), filepath.Join(dir, file))
}

func trustBind(i Instance) error {
	address := net.JoinHostPort(trustListen(i), strconv.Itoa(i.Port))
	tcp, e := net.Listen("tcp", address)
	if e != nil {
		return errors.New("TrustTunnel TCP address unavailable")
	}
	defer tcp.Close()
	metrics, e := net.Listen("tcp", "127.0.0.1:"+i.Options["metricsPort"])
	if e != nil {
		return errors.New("TrustTunnel metrics port in use")
	}
	defer metrics.Close()
	if i.Options["protocol"] == "both" {
		udp, e := net.ListenPacket("udp", address)
		if e != nil {
			return errors.New("TrustTunnel UDP address unavailable")
		}
		udp.Close()
	}
	return nil
}

func prepareTrustServer(i Instance, dir, _ string) (Launch, error) {
	i.Enabled = true
	if e := ValidateTrustTunnelServer(i); e != nil {
		return Launch{}, e
	}
	users, e := trustUsers(i)
	if e != nil {
		return Launch{}, e
	}
	o := i.Options
	// The upstream credentials reader (1.3.1 demangle_toml_string) strips
	// double quotes only, leaving single quotes or escape sequences literal.
	// trustUsers rejects backslashes, double quotes and control characters.
	var creds strings.Builder
	for _, u := range users {
		fmt.Fprintf(&creds, "[[client]]\nusername = \"%s\"\npassword = \"%s\"\n", u.Username, u.Password)
		if u.MaxConnections > 0 {
			fmt.Fprintf(&creds, "max_http2_conns = %d\nmax_http3_conns = %d\n", u.MaxConnections, u.MaxConnections)
		}
	}
	hosts, e := toml.Marshal(map[string]any{"main_hosts": []map[string]string{{
		"hostname": o["hostname"], "cert_chain_path": o["certificate"], "private_key_path": o["privateKey"],
	}}})
	if e != nil {
		return Launch{}, errors.New("cannot serialize TrustTunnel TLS host")
	}
	// Upstream 1.3.1 also initializes the metrics codec from the HTTP/1 listener settings.
	settings := fmt.Sprintf(`listen_address = %q
ipv6_available = false
allow_private_network_connections = false
credentials_file = "credentials.toml"
[listen_protocols.http1]
[listen_protocols.http2]
[metrics]
address = "127.0.0.1:%s"
per_client_metrics = true
`, net.JoinHostPort(trustListen(i), strconv.Itoa(i.Port)), o["metricsPort"])
	if o["protocol"] == "both" {
		settings += "[listen_protocols.quic]\n"
	}
	for _, f := range []struct {
		name string
		data []byte
	}{{"hosts.toml", hosts}, {"vpn.toml", []byte(settings)}, {"credentials.toml", []byte(creds.String())}, {trustTLSSum, trustTLS(i)}} {
		if err := trustFile(dir, f.name, f.data); err != nil {
			return Launch{}, errors.New("cannot save private TrustTunnel files")
		}
	}
	return Launch{Args: []string{"vpn.toml", "hosts.toml"}, Check: func() error { return trustBind(i) }}, nil
}

const trustTLSSum = "tls.sum"

func trustTLS(i Instance) []byte {
	h := sha256.New()
	for _, key := range []string{"certificate", "privateKey"} {
		data, _ := os.ReadFile(i.Options[key])
		fmt.Fprintf(h, "%d:%s", len(data), data)
	}
	return h.Sum(nil)
}

// reloadTrustTLS picks up files renewed in place. The endpoint rereads them on
// SIGHUP without dropping sessions, but exits if the new pair is unusable.
func reloadTrustTLS(i Instance, dir string, c *child) {
	path := filepath.Join(dir, trustTLSSum)
	old, err := os.ReadFile(path)
	sum := trustTLS(i)
	// An endpoint that is not ready yet may not handle the signal.
	if err != nil || bytes.Equal(old, sum) || !c.ready || !c.alive() {
		return
	}
	if ValidateTrustTunnelServer(i) != nil {
		const message = "renewed TLS certificate or key is invalid; still using the previous one"
		if n := len(c.events); n == 0 || !strings.HasSuffix(c.events[n-1], message) {
			c.event(message)
		}
		return
	}
	if trustFile(dir, trustTLSSum, sum) == nil && c.cmd.Process.Signal(syscall.SIGHUP) == nil {
		c.event("TLS certificate reloaded")
	}
}

// Inbound and Outbound preserve the native /clients fields. In 1.3.1 they
// measure bytes from the destination and toward the destination respectively.
type TrustTunnelStat struct {
	Username string `json:"username"`
	Sessions int    `json:"sessions"`
	Inbound  int64  `json:"inbound"`
	Outbound int64  `json:"outbound"`
}

func trustLocal(ctx context.Context, port int, path string) ([]byte, error) {
	if port < 1024 || port > 65535 {
		return nil, errors.New("invalid metrics port")
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	req, e := http.NewRequestWithContext(ctx, "GET", fmt.Sprintf("http://127.0.0.1:%d%s", port, path), nil)
	if e != nil {
		return nil, e
	}
	// Direct, loopback-only, bounded and never follow a redirect.
	tr := http.Transport{DisableKeepAlives: true, DisableCompression: true, MaxResponseHeaderBytes: 16384}
	res, e := tr.RoundTrip(req)
	if e != nil {
		return nil, errors.New("TrustTunnel metrics unavailable")
	}
	defer res.Body.Close()
	if res.StatusCode != 200 {
		return nil, errors.New("unexpected TrustTunnel metrics status")
	}
	const max = 8 << 20
	body, e := io.ReadAll(io.LimitReader(res.Body, max+1))
	if e != nil || len(body) > max {
		return nil, errors.New("invalid TrustTunnel metrics size")
	}
	return body, nil
}
func TrustTunnelClients(ctx context.Context, metricsPort int) ([]TrustTunnelStat, error) {
	data, e := trustLocal(ctx, metricsPort, "/clients")
	if e != nil {
		return nil, e
	}
	var result []struct {
		Username string `json:"username"`
		Sessions *int   `json:"sessions"`
		Inbound  *int64 `json:"inbound"`
		Outbound *int64 `json:"outbound"`
	}
	if json.Unmarshal(data, &result) != nil || result == nil {
		return nil, errors.New("invalid TrustTunnel metrics")
	}
	seen := map[string]bool{}
	rows := make([]TrustTunnelStat, 0, len(result))
	for _, r := range result {
		if r.Username == "" || seen[r.Username] || r.Inbound == nil || r.Outbound == nil || r.Sessions == nil || *r.Inbound < 0 || *r.Outbound < 0 || *r.Sessions < 0 {
			return nil, errors.New("invalid TrustTunnel counters")
		}
		rows = append(rows, TrustTunnelStat{Username: r.Username, Sessions: *r.Sessions, Inbound: *r.Inbound, Outbound: *r.Outbound})
		seen[r.Username] = true
	}
	return rows, nil
}
func TrustTunnelReady(i Instance) bool {
	n, e := strconv.Atoi(i.Options["metricsPort"])
	if e != nil {
		return false
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if _, e = trustLocal(ctx, n, "/health-check"); e != nil {
		return false
	}
	_, e = TrustTunnelClients(ctx, n)
	return e == nil
}

type TrustTunnelProfile struct {
	Hostname, Address, Username, Password, Protocol, Certificate string
}

func trustClient(i Instance) TrustTunnelProfile {
	o := i.Options
	return TrustTunnelProfile{o["hostname"], o["address"], o["username"], o["password"], o["protocol"], o["certificate"]}
}
func (p TrustTunnelProfile) validate() ([]byte, error) {
	if !trustHost(p.Hostname) || !validPaqetTarget(p.Address) || !trustAuth(p.Username, p.Password) {
		return nil, errors.New("invalid TrustTunnel endpoint or account")
	}
	if p.Protocol != "" && p.Protocol != "http2" && p.Protocol != "http3" {
		return nil, errors.New("invalid TrustTunnel transport")
	}
	if p.Certificate == "" || p.Certificate == "system" {
		return nil, nil
	}
	raw := strings.TrimSpace(p.Certificate)
	var der []byte
	if strings.HasPrefix(raw, "-----BEGIN CERTIFICATE-----") {
		rest := []byte(raw)
		for len(rest) > 0 {
			block, left := pem.Decode(rest)
			if block == nil || block.Type != "CERTIFICATE" || len(block.Headers) != 0 {
				return nil, errors.New("invalid TrustTunnel PEM certificate")
			}
			der = append(der, block.Bytes...)
			rest = []byte(strings.TrimSpace(string(left)))
		}
	} else {
		var err error
		der, err = base64.StdEncoding.DecodeString(raw)
		if err != nil {
			return nil, errors.New("invalid TrustTunnel certificate encoding")
		}
	}
	certs, e := x509.ParseCertificates(der)
	if e != nil || len(certs) == 0 || len(der) > 16383 {
		return nil, errors.New("invalid or oversized TrustTunnel certificate")
	}
	if err := checkTrustCert(certs[0], p.Hostname); err != nil {
		return nil, err
	}
	return der, nil
}

func (p TrustTunnelProfile) endpoint() (map[string]any, error) {
	der, e := p.validate()
	if e != nil {
		return nil, e
	}
	transport := p.Protocol
	if transport == "" {
		transport = "http2"
	}
	out := map[string]any{"hostname": p.Hostname, "addresses": []string{p.Address}, "has_ipv6": false, "username": p.Username, "password": p.Password, "skip_verification": false, "upstream_protocol": transport}
	if len(der) > 0 {
		certs, _ := x509.ParseCertificates(der)
		var chain strings.Builder
		for _, c := range certs {
			if e = pem.Encode(&chain, &pem.Block{Type: "CERTIFICATE", Bytes: c.Raw}); e != nil {
				return nil, errors.New("cannot render TrustTunnel certificate")
			}
		}
		out["certificate"] = chain.String()
	}
	return out, nil
}

// TOML returns the endpoint document accepted by the official setup wizard.
func (p TrustTunnelProfile) TOML() (string, error) {
	endpoint, e := p.endpoint()
	if e != nil {
		return "", e
	}
	data, e := toml.Marshal(endpoint)
	if e != nil {
		return "", errors.New("cannot encode TrustTunnel endpoint")
	}
	return string(data), nil
}

// Link implements the official v2 static profile wire format. Every field
// is bounded at 16383 bytes, so each QUIC length fits in one or two bytes.
func (p TrustTunnelProfile) Link() (string, error) {
	der, e := p.validate()
	if e != nil {
		return "", e
	}
	var payload []byte
	field := func(tag byte, value []byte) {
		payload = append(payload, tag)
		n := len(value)
		if n >= 64 {
			payload = append(payload, byte(n>>8)|0x40)
		}
		payload = append(payload, byte(n))
		payload = append(payload, value...)
	}
	field(0, []byte{2})
	field(1, []byte(p.Hostname))
	field(2, []byte(p.Address))
	field(4, []byte{0})
	field(5, []byte(p.Username))
	field(6, []byte(p.Password))
	if len(der) > 0 {
		field(8, der)
	}
	if p.Protocol == "http3" {
		field(9, []byte{2})
	}
	return "tt://?" + base64.RawURLEncoding.EncodeToString(payload), nil
}

func prepareTrustClient(i Instance, dir, _ string) (Launch, error) {
	profile, e := trustClient(i).endpoint()
	if e != nil {
		return Launch{}, e
	}
	data, e := toml.Marshal(map[string]any{"loglevel": "info", "vpn_mode": "general", "killswitch_enabled": true, "exclusions": []string{}, "endpoint": profile, "listener": map[string]any{"socks": map[string]string{"address": addr(i)}}})
	if e != nil {
		return Launch{}, errors.New("cannot encode TrustTunnel client")
	}
	if e = trustFile(dir, "client.toml", data); e != nil {
		return Launch{}, errors.New("cannot save private TrustTunnel client settings")
	}
	return Launch{Args: []string{"--config", "client.toml"}}, nil
}
