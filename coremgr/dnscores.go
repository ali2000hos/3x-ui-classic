package coremgr

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// Only UDP can cross hosts. Authentication belongs to the local TCP backend.
const dnsttSource = "https://www.bamsoftware.com/software/dnstt/dnstt-20260501.zip"

func dnsRelease(kind, platform, arch string) (Release, bool) {
	if platform != "linux" || (arch != "arm64" && arch != "amd64") {
		return Release{}, false
	}
	switch kind {
	case "slipstream-client", "slipstream-server":
		cpu, hash := "arm64", "4220db98c49617c8453514afe6ea7455ccc6f31aad14f206643e9d81cd9b7e31"
		if arch == "amd64" {
			cpu, hash = "x86_64", "5572d407d685a4a87e4de5a7121566d48ac719068e50ad69705793dc6d9ff682"
		}
		dir := "slipstream-linux-" + cpu
		return Release{Version: "v0.1.1", URL: "https://github.com/Mygod/slipstream-rust/releases/download/v0.1.1/" + dir + ".tar.gz", SHA256: hash, Files: map[string]string{dir + "/" + kind: "core"}}, true
	case "dnstt-client", "dnstt-server":
		// Reproducible, static builds of the signed source. See docs/DNSCORES.md.
		digest := map[string]string{
			"dnstt-client-amd64": "b8b549dd3865dd6213ec3d1b4a0cc506139e690869b4aa740dd07f00d1983b6e",
			"dnstt-client-arm64": "3cd0ab36e9b60f0db943d76803731839c6975d361fe3b687c68cec7da50e51f7",
			"dnstt-server-amd64": "b9ce449071e7542eac1d688bd9da310e4d66c97eb660fc5d1ec74e6342219734",
			"dnstt-server-arm64": "bf02f4ee987aa6ef19cf8f32420e8e31ded8a7fd1c7ad5c3360ad62d63f3eec0",
		}[kind+"-"+arch]
		return Release{Version: "20260501", URL: dnsttSource, SHA256: digest, Raw: true, Files: map[string]string{"core": "core"}}, true
	}
	return Release{}, false
}

// DNSTT does not distribute official binaries. Install reads only a fixed,
// admin-staged artifact. The normal extract path checks its size and digest.
func (m *Manager) dnsttArchive(ctx context.Context, r Release) (*http.Response, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	for _, kind := range []string{"dnstt-server", "dnstt-client"} {
		expected, ok := dnsRelease(kind, runtime.GOOS, runtime.GOARCH)
		if !ok || r.SHA256 != expected.SHA256 || r.Version != expected.Version || r.URL != dnsttSource || !r.Raw {
			continue
		}
		name := "import/" + kind + "-" + expected.Version + "-linux-" + runtime.GOARCH
		missing := fmt.Errorf("stage verified build under cores/%s (docs/DNSCORES.md)", name)
		root, err := os.OpenRoot(m.root)
		if err != nil {
			return nil, missing
		}
		defer root.Close()
		st, err := root.Lstat(name)
		if err != nil || !st.Mode().IsRegular() || st.Mode().Perm()&0022 != 0 {
			return nil, missing
		}
		f, err := root.Open(name)
		if err != nil {
			return nil, missing
		}
		info, err := f.Stat()
		if err != nil || !os.SameFile(info, st) {
			f.Close()
			return nil, missing
		}
		return &http.Response{StatusCode: http.StatusOK, Body: f, ContentLength: info.Size()}, nil
	}
	return nil, errors.New("unsupported DNSTT build")
}

func init() {
	for _, kind := range []string{"slipstream-server", "slipstream-client", "dnstt-server", "dnstt-client"} {
		server := strings.HasSuffix(kind, "-server")
		slip := strings.HasPrefix(kind, "slipstream-")
		label, notice := "DNSTT", "Stage signed-source build under cores/import before Install. "
		supported := true
		if slip {
			label, notice = "Slipstream Rust", "Requires Linux glibc 2.34+, libgcc and OpenSSL 3. "
			loader := map[string]string{"amd64": "/lib64/ld-linux-x86-64.so.2", "arm64": "/lib/ld-linux-aarch64.so.1"}[runtime.GOARCH]
			_, err := os.Stat(loader)
			supported = err == nil
		}
		if server {
			label += " · server"
		} else {
			label += " · client"
		}
		d := Driver{Kind: kind, Title: label, Fields: dnsFields(server, slip), Notice: notice + "UDP defaults to loopback. No native user accounts. Readiness reports local socket status only.", Validate: validateDNSCore, Prepare: prepareDNSCore, Proxy: func(Instance) bool { return false }, Ready: dnsSocketReady}
		if pin, ok := dnsRelease(kind, runtime.GOOS, runtime.GOARCH); ok && supported {
			d.Releases = []Release{pin}
		}
		Register(d)
	}
}

func dnsFields(server, slip bool) []Field {
	fields := []Field{{Key: "domain", Label: "DNS name", Hint: "Use the same DNS name on both endpoints."}}
	if server {
		fields = append(fields, Field{Key: "listen", Label: "Server UDP bind IP", Hint: "Blank uses 127.0.0.1. Use a specific interface IP only with a protected backend."}, Field{Key: "targetPort", Label: "Protected TCP backend port", Hint: "127.0.0.1 only. Configure user authentication and accounting on this backend."})
	} else {
		fields = append(fields, Field{Key: "peer", Label: "Server UDP IP", Hint: "Blank uses 127.0.0.1. TCP still listens only on 127.0.0.1."}, Field{Key: "peerPort", Label: "Server UDP port"})
	}
	if slip {
		fields = append(fields, Field{Key: "certificate", Label: "Pinned certificate", Hint: "Base64 of the PEM certificate. DNS SAN must cover the selected name.", Secret: true})
		if server {
			fields = append(fields, Field{Key: "privateKey", Label: "Private key", Hint: "Base64 of the corresponding PEM private key.", Secret: true}, Field{Key: "connections", Label: "Connection limit", Hint: "Total for the server, 1–256. Blank uses 256."})
		}
	} else if server {
		fields = append(fields, Field{Key: "privateKey", Label: "Server private key", Hint: "64 hex characters.", Secret: true})
	} else {
		fields = append(fields, Field{Key: "publicKey", Label: "Server public key", Hint: "64 hex characters."})
	}
	return fields
}

func dnsHost(s string) string {
	if s == "" {
		return "127.0.0.1"
	}
	return s
}

func validDNSHost(s string) bool {
	ip, err := netip.ParseAddr(dnsHost(s))
	return err == nil && ip.Zone() == "" && !ip.Is4In6() && (ip.IsLoopback() || ip.IsGlobalUnicast())
}

func dnsName(s string) bool {
	if len(s) > 100 || !strings.Contains(s, ".") || net.ParseIP(s) != nil {
		return false
	}
	for _, label := range strings.Split(s, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, c := range label {
			if c != '-' && !(c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z') {
				return false
			}
		}
	}
	return true
}
func dnsNumber(s string, max int) bool {
	n, e := strconv.Atoi(s)
	return e == nil && n > 0 && n <= max && strconv.Itoa(n) == s
}
func dnsCertificate(i Instance) ([]byte, []byte, error) {
	cert, err := base64.StdEncoding.DecodeString(i.Options["certificate"])
	if err != nil {
		return nil, nil, errors.New("invalid certificate encoding")
	}
	block, rest := pem.Decode(cert)
	if block == nil || block.Type != "CERTIFICATE" || strings.TrimSpace(string(rest)) != "" {
		return nil, nil, errors.New("provide a single PEM certificate")
	}
	leaf, err := x509.ParseCertificate(block.Bytes)
	now := time.Now()
	if err != nil || now.Before(leaf.NotBefore) || !now.Before(leaf.NotAfter) || leaf.VerifyHostname(i.Options["domain"]) != nil {
		return nil, nil, errors.New("certificate invalid, expired or missing matching DNS SAN")
	}
	if i.Kind == "slipstream-client" {
		return cert, nil, nil
	}
	key, err := base64.StdEncoding.DecodeString(i.Options["privateKey"])
	if err != nil {
		return nil, nil, errors.New("invalid key encoding")
	}
	if _, err = tls.X509KeyPair(cert, key); err != nil {
		return nil, nil, errors.New("certificate and key do not match")
	}
	return cert, key, nil
}
func validateDNSFields(i Instance) error {
	d, ok := drivers[i.Kind]
	if !ok || !(dnsServer(i.Kind) || dnsClient(i.Kind)) {
		return errors.New("unknown DNS core")
	}
	for k, v := range i.Options {
		found := false
		for _, f := range d.Fields {
			if f.Key == k {
				found = true
				break
			}
		}
		if !found || len(v) > 16384 || strings.ContainsAny(v, "\x00\r\n") {
			return errors.New("invalid DNS core field")
		}
	}
	if !dnsName(i.Options["domain"]) {
		return errors.New("invalid DNS name")
	}
	host, port := "peer", "peerPort"
	if strings.HasSuffix(i.Kind, "-server") {
		host, port = "listen", "targetPort"
	}
	if !validDNSHost(i.Options[host]) {
		return errors.New("expected a specific unicast IP address")
	}
	if !dnsNumber(i.Options[port], 65535) {
		return errors.New("invalid DNS core port")
	}
	return nil
}

func validateDNSCore(i Instance) error {
	if err := validateDNSFields(i); err != nil {
		return err
	}
	if strings.HasPrefix(i.Kind, "dnstt-") || strings.HasPrefix(i.Kind, "vaydns-") {
		key := "publicKey"
		if strings.HasSuffix(i.Kind, "-server") {
			key = "privateKey"
		}
		raw, e := hex.DecodeString(i.Options[key])
		if e != nil || len(raw) != 32 || strings.Trim(i.Options[key], "0") == "" {
			return errors.New("expected a 32-byte server key encoded in hex")
		}
		return nil
	}
	if n := i.Options["connections"]; n != "" && !dnsNumber(n, 256) {
		return errors.New("invalid server connection limit")
	}
	_, _, err := dnsCertificate(i)
	return err
}
func dnsPrivateFile(dir, name string, b []byte) (string, error) {
	dest := filepath.Join(dir, name)
	file, e := os.CreateTemp(dir, ".dns-*")
	if e != nil {
		return "", e
	}
	defer os.Remove(file.Name())
	_, e = file.Write(b)
	if err := file.Close(); e == nil {
		e = err
	}
	if e != nil {
		return "", e
	}
	return dest, os.Rename(file.Name(), dest)
}

// Check the local socket without opening a stream to the backend.
func dnsBind(i Instance) error {
	if strings.HasSuffix(i.Kind, "-server") {
		l, e := net.ListenPacket("udp", net.JoinHostPort(dnsHost(i.Options["listen"]), strconv.Itoa(i.Port)))
		if e != nil {
			return e
		}
		return l.Close()
	}
	l, e := net.Listen("tcp4", addr(i))
	if e != nil {
		return e
	}
	return l.Close()
}
func dnsSocketReady(i Instance) bool { return errors.Is(dnsBind(i), syscall.EADDRINUSE) }
func prepareDNSCore(i Instance, dir, _ string) (Launch, error) {
	if e := validateDNSCore(i); e != nil {
		return Launch{}, e
	}
	spec := Launch{Check: func() error {
		if dnsBind(i) != nil {
			return errors.New("local socket unavailable")
		}
		return nil
	}}
	o := i.Options
	backend := "127.0.0.1:" + o["targetPort"]
	peer := net.JoinHostPort(dnsHost(o["peer"]), o["peerPort"])
	listen := dnsHost(o["listen"])
	domain := o["domain"]
	port := strconv.Itoa(i.Port)
	if strings.HasPrefix(i.Kind, "dnstt-") {
		key := "publicKey"
		if i.Kind == "dnstt-server" {
			key = "privateKey"
		}
		path, e := dnsPrivateFile(dir, "dnstt.key", []byte(o[key]+"\n"))
		if e != nil {
			return Launch{}, e
		}
		if i.Kind == "dnstt-server" {
			spec.Args = []string{"-udp", net.JoinHostPort(listen, port), "-privkey-file", path, domain, backend}
		} else {
			spec.Args = []string{"-udp", peer, "-pubkey-file", path, domain, addr(i)}
		}
		return spec, nil
	}
	cert, key, e := dnsCertificate(i)
	if e != nil {
		return Launch{}, e
	}
	cp, e := dnsPrivateFile(dir, "cert.pem", cert)
	if e != nil {
		return Launch{}, e
	}
	spec.Args = []string{"--domain", domain, "--cert", cp}
	if i.Kind == "slipstream-server" {
		kp, e := dnsPrivateFile(dir, "key.pem", key)
		if e != nil {
			return Launch{}, e
		}
		spec.Args = append(spec.Args, "--dns-listen-host", listen, "--dns-listen-port", port, "--target-address", backend, "--key", kp, "--reset-seed", filepath.Join(dir, "reset-seed"))
		if n := o["connections"]; n != "" {
			spec.Args = append(spec.Args, "--max-connections", n)
		}
	} else {
		spec.Args = append(spec.Args, "--tcp-listen-host", "127.0.0.1", "--tcp-listen-port", port, "--resolver", peer)
	}
	return spec, nil
}
