package localops

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"time"

	"github.com/quic-go/quic-go/http3"
)

type Certificate struct {
	Domain, Problem string
	Expires         int64
}
type Generation struct {
	Policy  Policy
	Text    string
	Ranges  []string
	Applied int64
}
type State struct {
	Active, Previous         *Generation
	Ranges                   []string
	Updated                  int64
	LastMaintenance, Problem string
}
type Host struct {
	Root, Config string
	Run          func(context.Context, string, ...string) error
	Probe        func(string) error
}

func NewHost(root string) Host {
	if _, e := os.Stat("/etc/alpine-release"); e == nil {
		return Host{Root: root, Config: "/etc/nginx/http.d/3x-ui-classic.conf", Run: run}
	}
	return Host{Root: root, Config: "/etc/nginx/conf.d/3x-ui-classic.conf", Run: run}
}
func run(ctx context.Context, name string, args ...string) error {
	if runtime.GOOS != "linux" || os.Getenv("XUI_MANAGE_NGINX") != "true" {
		return errors.New("host management disabled: XUI_MANAGE_NGINX=true required")
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, name, args...)
	b, e := cmd.CombinedOutput()
	if e != nil {
		return fmt.Errorf("%s failed: %w %.500s", filepath.Base(name), e, b)
	}
	if name == "/usr/sbin/nginx" && strings.Contains(string(b), "conflicting server name") {
		return errors.New("conflicting Nginx server name")
	}
	return nil
}
func Cert(h string) (Certificate, *x509.Certificate) {
	out := Certificate{Domain: h}
	if !ValidHost(h) {
		out.Problem = "invalid domain"
		return out, nil
	}
	dir := filepath.Join("/etc/letsencrypt/live", h)
	pair, e := tls.LoadX509KeyPair(filepath.Join(dir, "fullchain.pem"), filepath.Join(dir, "privkey.pem"))
	if e != nil {
		out.Problem = "missing or mismatched certificate/key"
		return out, nil
	}
	leaf, e := x509.ParseCertificate(pair.Certificate[0])
	if e != nil || leaf.VerifyHostname(h) != nil {
		out.Problem = "certificate does not match domain"
		return out, nil
	}
	out.Expires = leaf.NotAfter.Unix()
	if time.Now().Before(leaf.NotBefore) || time.Now().After(leaf.NotAfter) {
		out.Problem = "certificate outside validity period"
		return out, nil
	}
	return out, leaf
}

var generationHeader = regexp.MustCompile("add_header X-XUI-Generation ([0-9a-f]{64});")

// nginx -s reload only submits a signal. A previous worker may still be serving
// the same hostname with the same certificate and different routes.
func (host Host) probe(g *Generation, h string) error {
	if host.Probe != nil {
		return host.Probe(h)
	}
	generation := ""
	if m := generationHeader.FindStringSubmatch(g.Text); m != nil {
		generation = m[1]
	}
	status, leaf := Cert(h)
	if leaf == nil {
		return errors.New(status.Problem)
	}
	roots := x509.NewCertPool()
	roots.AddCert(leaf)
	tr := &http.Transport{DisableKeepAlives: true, TLSClientConfig: &tls.Config{RootCAs: roots, ServerName: h, MinVersion: tls.VersionTLS12}}
	defer tr.CloseIdleConnections()
	c := &http.Client{Transport: tr, Timeout: 2 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	var last error
	for n := 0; n < 6; n++ {
		time.Sleep(250 * time.Millisecond)
		req, _ := http.NewRequest("GET", "https://127.0.0.1/__xui_check", nil)
		req.Host = h
		resp, e := c.Do(req)
		if e != nil {
			continue
		}
		resp.Body.Close()
		if resp.StatusCode == 200 && resp.Header.Get("X-XUI-Site") == h && resp.Header.Get("X-XUI-Generation") == generation && resp.TLS.PeerCertificates[0].Equal(leaf) {
			http3 := false
			for _, site := range g.Policy.Sites {
				http3 = http3 || site.Domain == h && site.HTTP3
			}
			if !http3 {
				return nil
			}
			if last = probeHTTP3(h, generation, roots, leaf); last == nil {
				return nil
			}
		}
	}
	if last != nil {
		return last
	}
	return fmt.Errorf("local HTTPS check failed for %s; verify conf.d inclusion and certificate", h)
}
func (h Host) path() string         { return filepath.Join(h.Root, "local", "sites.json") }
func (h Host) Read() (State, error) { var st State; e := loadJSON(h.path(), &st); return st, e }
func (h Host) loadFile() (string, error) {
	info, e := os.Lstat(h.Config)
	if os.IsNotExist(e) {
		return "", nil
	}
	if e != nil {
		return "", e
	}
	if !info.Mode().IsRegular() {
		return "", errors.New("refusing an unmanaged Nginx file")
	}
	b, e := os.ReadFile(h.Config)
	if e != nil {
		return "", e
	}
	if !strings.HasPrefix(string(b), Header) {
		return "", errors.New("refusing an unmanaged Nginx file")
	}
	return string(b), nil
}
func (h Host) unchanged(expected string) error {
	current, err := h.loadFile()
	if err != nil {
		return err
	}
	if current != expected {
		return errors.New("Nginx file changed outside the panel")
	}
	return nil
}
func (h Host) write(expected, text string) error {
	if err := h.unchanged(expected); err != nil {
		return err
	}
	if text == "" {
		e := os.Remove(h.Config)
		if os.IsNotExist(e) {
			return nil
		}
		return e
	}
	return atomicFile(h.Config, func(f *os.File) error { _, e := f.WriteString(text); return e })
}
func (h Host) reload(ctx context.Context) error {
	if e := h.Run(ctx, "/usr/sbin/nginx", "-t"); e != nil {
		return e
	}
	return h.Run(ctx, "/usr/sbin/nginx", "-s", "reload")
}
func (h Host) check(g *Generation) error {
	for _, s := range g.Policy.Sites {
		if e := h.probe(g, s.Domain); e != nil {
			return e
		}
	}
	return nil
}
func (h Host) replace(ctx context.Context, st State, g *Generation) error {
	st.Problem = ""
	return h.activate(ctx, st, g)
}
func (h Host) activate(ctx context.Context, st State, g *Generation) error {
	if e := checkSiteAssets(g.Policy); e != nil {
		return e
	}
	// a missing file (restored backup, removed by hand) is rebuilt; a changed one is refused
	old, e := h.loadFile()
	if e != nil {
		return e
	}
	if old != "" && (st.Active == nil || old != st.Active.Text) {
		return errors.New("Nginx file changed outside the panel")
	}
	if e = h.Run(ctx, "/usr/sbin/nginx", "-t"); e != nil {
		return e
	}
	if e = h.write(old, g.Text); e != nil {
		return e
	}
	if e = h.reload(ctx); e == nil {
		e = h.check(g)
	}
	if e == nil {
		e = h.unchanged(g.Text)
	}
	previous := st.Active
	if e == nil {
		prev := st.Active
		if prev == nil {
			prev = &Generation{}
		}
		st.Active = g
		st.Previous = prev
		e = saveJSON(h.path(), st)
	}
	if e != nil {
		restore := h.write(g.Text, old)
		if restore == nil {
			restore = h.reload(context.Background())
		}
		if restore == nil && previous != nil && old != "" {
			restore = h.check(previous)
		}
		if restore != nil {
			return errors.Join(e, fmt.Errorf("rollback failed: %w", restore))
		}
		return fmt.Errorf("previous configuration restored: %w", e)
	}
	return nil
}
func (h Host) Rollback(ctx context.Context, st State) error {
	if st.Previous == nil {
		return errors.New("no previous configuration")
	}
	return h.replace(ctx, st, st.Previous)
}
func validEmail(s string) bool { return mailbox.MatchString(s) && ValidHost(strings.Split(s, "@")[1]) }

var mailbox = regexp.MustCompile("^[A-Za-z0-9._+-]{1,64}@[a-zA-Z0-9.-]+$")

// Fail locally before spending an issuance attempt on a missing include,
// inaccessible webroot or a listener owned by another HTTP server.
func checkWebroot(ctx context.Context, domain string) error {
	dir := filepath.Join(ChallengeRoot, ".well-known", "acme-challenge")
	if err := os.MkdirAll(dir, 0755); err != nil {
		return err
	}
	f, err := os.CreateTemp(dir, "xui-check-")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	name := filepath.Base(f.Name())
	_, err = f.WriteString(name)
	if err == nil {
		err = f.Chmod(0644)
	}
	if err = errors.Join(err, f.Close()); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	client := http.Client{Transport: &http.Transport{DisableKeepAlives: true}, Timeout: time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	for n := 0; n < 10; n++ {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(150 * time.Millisecond):
		}
		req, err := http.NewRequestWithContext(ctx, "GET", "http://127.0.0.1/.well-known/acme-challenge/"+name, nil)
		if err != nil {
			return err
		}
		req.Host = domain
		resp, err := client.Do(req)
		if err != nil {
			continue
		}
		body, err := io.ReadAll(io.LimitReader(resp.Body, int64(len(name)+1)))
		resp.Body.Close()
		if err == nil && resp.StatusCode == http.StatusOK && string(body) == name {
			return nil
		}
	}
	return fmt.Errorf("local HTTP challenge failed for %s; verify port 80 and webroot permissions", domain)
}

// A certbot --cert-name update must not drop other hosts from a shared
// lineage. Existing multi-name certificates may still be served by Nginx.
func checkLineage(path, domain string) error {
	b, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	block, _ := pem.Decode(b)
	if block == nil {
		return errors.New("invalid existing certificate")
	}
	leaf, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return err
	}
	if len(leaf.DNSNames) != 1 || !strings.EqualFold(leaf.DNSNames[0], domain) || len(leaf.IPAddresses) != 0 {
		return errors.New("refusing to replace a shared or unrelated certificate; renew it through the system certificate manager")
	}
	return nil
}

// A transient HTTP-only site allows webroot issuance before the first TLS reload.
func (h Host) Issue(ctx context.Context, st State, domain, email string, dual bool) (ret error) {
	if !ValidHost(domain) || !validEmail(email) {
		return errors.New("valid ACME email and hostname required")
	}
	if e := checkLineage(filepath.Join("/etc/letsencrypt/live", domain, "fullchain.pem"), domain); e != nil {
		return e
	}
	if e := h.Run(ctx, "/usr/sbin/nginx", "-t"); e != nil {
		return e
	}
	old, e := h.loadFile()
	if e != nil {
		return e
	}
	if old != "" && (st.Active == nil || old != st.Active.Text) {
		return errors.New("Nginx state changed")
	}
	active := false
	if st.Active != nil && old != "" {
		for _, site := range st.Active.Policy.Sites {
			if site.Domain == domain {
				active = true
			}
		}
	}
	if !active {
		temporary := Header + old + HTTPServer(domain, dual)
		if e = h.write(old, temporary); e != nil {
			return e
		}
		defer func() {
			restore := h.write(temporary, old)
			if restore == nil {
				restore = h.reload(context.Background())
			}
			if restore != nil {
				ret = errors.Join(ret, fmt.Errorf("challenge cleanup failed: %w", restore))
			}
		}()
		if e = h.reload(ctx); e != nil {
			return e
		}
	}
	if e = checkWebroot(ctx, domain); e != nil {
		return e
	}
	if e = h.Run(ctx, "/usr/bin/certbot", "certonly", "--non-interactive", "--agree-tos", "--email", email, "--webroot", "-w", ChallengeRoot, "--keep-until-expiring", "--cert-name", domain, "-d", domain); e != nil {
		return e
	}
	status, leaf := Cert(domain)
	if leaf == nil {
		return errors.New(status.Problem)
	}
	if active {
		if e = h.unchanged(old); e != nil {
			return e
		}
		if e = h.reload(ctx); e != nil {
			return e
		}
		return h.probe(st.Active, domain)
	}
	return nil
}
func Refresh(ctx context.Context, client *http.Client) ([]string, error) {
	all := []string{}
	for _, family := range []string{"v4", "v6"} {
		req, _ := http.NewRequestWithContext(ctx, "GET", "https://www.cloudflare.com/ips-"+family, nil)
		resp, e := client.Do(req)
		if e != nil {
			return nil, e
		}
		b, e := io.ReadAll(io.LimitReader(resp.Body, 65537))
		resp.Body.Close()
		if e != nil || resp.StatusCode != 200 || len(b) > 65536 {
			return nil, errors.New("Cloudflare range request failed")
		}
		ranges, e := ParseRanges(string(b), family == "v6")
		if e != nil {
			return nil, e
		}
		all = append(all, ranges...)
	}
	return all, nil
}
func revision(st State) string { b, _ := json.Marshal(st); return Fingerprint(string(b)) }

// verifyTarget checks that the service listens and, for TLS, that Nginx will accept its
// certificate for the site's name; otherwise every request on the route would be a 502.
func verifyTarget(t Target, domain string) error {
	conn, e := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", fmt.Sprint(t.Port)), time.Second)
	if e != nil {
		return fmt.Errorf("local service unavailable: %s", t.Label)
	}
	if !t.TLS {
		return conn.Close()
	}
	secure := tls.Client(conn, &tls.Config{ServerName: domain, MinVersion: tls.VersionTLS12})
	defer secure.Close()
	_ = secure.SetDeadline(time.Now().Add(3 * time.Second))
	if e = secure.Handshake(); e != nil {
		return fmt.Errorf("%s needs a publicly trusted certificate for %s: %w", t.Label, domain, e)
	}
	return nil
}

// Check the UDP listener independently of TCP fallback and public DNS.
func probeHTTP3(domain, generation string, roots *x509.CertPool, leaf *x509.Certificate) error {
	tr := &http3.Transport{TLSClientConfig: &tls.Config{RootCAs: roots, ServerName: domain, MinVersion: tls.VersionTLS13}}
	defer tr.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://127.0.0.1/__xui_check", nil)
	if err != nil {
		return err
	}
	req.Host = domain
	resp, err := tr.RoundTrip(req)
	if err != nil {
		return fmt.Errorf("local HTTP/3 check failed for %s on UDP 443: %w", domain, err)
	}
	defer resp.Body.Close()
	if resp.ProtoMajor != 3 || resp.StatusCode != 200 || resp.Header.Get("X-XUI-Site") != domain || resp.Header.Get("X-XUI-Generation") != generation || resp.TLS == nil || !resp.TLS.PeerCertificates[0].Equal(leaf) {
		return fmt.Errorf("unexpected HTTP/3 response from %s", domain)
	}
	return nil
}
