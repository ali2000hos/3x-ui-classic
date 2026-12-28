package localops

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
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
		return Host{Root: root, Config: "/etc/nginx/http.d/3x-ui-classic.conf", Run: run, Probe: probe}
	}
	return Host{Root: root, Config: "/etc/nginx/conf.d/3x-ui-classic.conf", Run: run, Probe: probe}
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
func probe(h string) error {
	status, leaf := Cert(h)
	if leaf == nil {
		return errors.New(status.Problem)
	}
	roots := x509.NewCertPool()
	roots.AddCert(leaf)
	tr := &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots, ServerName: h, MinVersion: tls.VersionTLS12}}
	defer tr.CloseIdleConnections()
	c := &http.Client{Transport: tr, Timeout: 2 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	for n := 0; n < 6; n++ {
		time.Sleep(250 * time.Millisecond)
		req, _ := http.NewRequest("GET", "https://127.0.0.1/__xui_check", nil)
		req.Host = h
		resp, e := c.Do(req)
		if e != nil {
			continue
		}
		resp.Body.Close()
		if resp.StatusCode == 200 && resp.Header.Get("X-XUI-Site") == h && resp.TLS.PeerCertificates[0].Equal(leaf) {
			return nil
		}
	}
	return fmt.Errorf("local HTTPS check failed for %s; verify conf.d inclusion and certificate", h)
}
func (h Host) path() string         { return filepath.Join(h.Root, "local", "sites.json") }
func (h Host) Read() (State, error) { var st State; e := loadJSON(h.path(), &st); return st, e }
func (h Host) loadFile() (string, error) {
	b, e := os.ReadFile(h.Config)
	if os.IsNotExist(e) {
		return "", nil
	}
	if e != nil {
		return "", e
	}
	info, e := os.Lstat(h.Config)
	if e != nil || !info.Mode().IsRegular() || !strings.HasPrefix(string(b), Header) {
		return "", errors.New("refusing an unmanaged Nginx file")
	}
	return string(b), nil
}
func (h Host) write(text string) error {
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
		if e := h.Probe(s.Domain); e != nil {
			return e
		}
	}
	return nil
}
func (h Host) replace(ctx context.Context, st State, g *Generation) error {
	old, e := h.loadFile()
	if e != nil {
		return e
	}
	if (st.Active == nil && old != "") || (st.Active != nil && st.Active.Text != old) {
		return errors.New("Nginx file changed outside the panel")
	}
	if e = h.Run(ctx, "/usr/sbin/nginx", "-t"); e != nil {
		return e
	}
	if e = h.write(g.Text); e != nil {
		return e
	}
	if e = h.reload(ctx); e == nil {
		e = h.check(g)
	}
	if e == nil {
		prev := st.Active
		if prev == nil {
			prev = &Generation{}
		}
		st.Active = g
		st.Previous = prev
		st.Problem = ""
		e = saveJSON(h.path(), st)
	}
	if e != nil {
		restore := h.write(old)
		if restore == nil {
			restore = h.reload(context.Background())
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

// A transient HTTP-only site allows webroot issuance before the first TLS reload.
func (h Host) Issue(ctx context.Context, st State, domain, email string, dual bool) (ret error) {
	if !ValidHost(domain) || !mailbox.MatchString(email) || !ValidHost(strings.Split(email, "@")[1]) {
		return errors.New("valid ACME email and hostname required")
	}
	if e := h.Run(ctx, "/usr/sbin/nginx", "-t"); e != nil {
		return e
	}
	if e := os.MkdirAll(ChallengeRoot, 0755); e != nil {
		return e
	}
	old, e := h.loadFile()
	if e != nil {
		return e
	}
	if st.Active != nil && old != st.Active.Text || st.Active == nil && old != "" {
		return errors.New("Nginx state changed")
	}
	active := false
	if st.Active != nil {
		for _, site := range st.Active.Policy.Sites {
			if site.Domain == domain {
				active = true
			}
		}
	}
	if !active {
		if e = h.write(Header + old + HTTPServer(domain, dual)); e != nil {
			return e
		}
		defer func() {
			restore := h.write(old)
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
	if e = h.Run(ctx, "/usr/bin/certbot", "certonly", "--non-interactive", "--agree-tos", "--email", email, "--webroot", "-w", ChallengeRoot, "--keep-until-expiring", "--cert-name", domain, "-d", domain); e != nil {
		return e
	}
	status, leaf := Cert(domain)
	if leaf == nil {
		return errors.New(status.Problem)
	}
	if active {
		if e = h.reload(ctx); e != nil {
			return e
		}
		return h.Probe(domain)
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
func verifyTarget(t Target) error {
	conn, e := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", fmt.Sprint(t.Port)), time.Second)
	if e != nil {
		return fmt.Errorf("local service unavailable: %s", t.Label)
	}
	return conn.Close()
}
