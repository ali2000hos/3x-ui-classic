// Package coremgr manages pinned Linux tools. Only compiled drivers supply
// executables, arguments and paths. Panel input is never a shell command.
package coremgr

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

type Field struct {
	Key, Label, Hint string
	Options          []string
	Secret           bool
}
type Release struct {
	Raw                  bool
	Version, URL, SHA256 string
	// Archive path -> relative executable name. Primary executable is "core".
	Files map[string]string
}
type Launch struct {
	stdin        string
	cleanup      func()
	connectOnly  int // the only TCP port the child may connect to, where the kernel supports it
	gostObserver *gostObserver
	Args, Env    []string
	// Optional preflight for machine prerequisites. Never install from here.
	Check func() error
}
type Driver struct {
	Ready               func(Instance) bool
	Kind, Title, Notice string
	Fields              []Field
	Releases            []Release
	Validate            func(Instance) error
	// Prepare may only write private files under dir. Config is already validated.
	Prepare func(i Instance, dir, binDir string) (Launch, error)
	// Proxy indicates that the instance provides local SOCKS5.
	Proxy func(Instance) bool
	// Optional: preview or explicitly apply/remove host rules. No automatic apply.
	Network func(Instance, string) (string, error)
}

var drivers = map[string]Driver{}

func Register(d Driver) {
	if _, ok := drivers[d.Kind]; ok {
		panic("duplicate core")
	}
	drivers[d.Kind] = d
}
func find(kind, v string) (Release, error) {
	for _, r := range drivers[kind].Releases {
		if v == r.Version && v != "" {
			return r, nil
		}
	}
	return Release{}, errors.New("unsupported core version or architecture")
}
func (m *Manager) bin(kind, v string) string {
	if kind == VPN {
		kind = SingBox
	}
	return filepath.Join(m.root, "releases", kind, v)
}
func digest(path string) (string, error) {
	f, e := os.Open(path)
	if e != nil {
		return "", e
	}
	defer f.Close()
	h := sha256.New()
	_, e = io.Copy(h, f)
	return hex.EncodeToString(h.Sum(nil)), e
}
func verify(dir string, r Release) error {
	if r.Version == "system" && r.URL == "" {
		if kind := filepath.Base(filepath.Dir(dir)); hostVPN(kind) {
			return hostVPNInstalled(kind)
		}
		return installedTor()
	}
	var hashes map[string]string
	b, e := os.ReadFile(filepath.Join(dir, "manifest.json"))
	if e != nil {
		return e
	}
	if json.Unmarshal(b, &hashes) != nil || hashes["archive"] != r.SHA256 || hashes["core"] == "" || r.Raw && hashes["core"] != r.SHA256 {
		return errors.New("invalid local manifest")
	}
	for _, p := range r.Files {
		h, e := digest(filepath.Join(dir, p))
		if e != nil || hashes[p] != h {
			return errors.New("installed executable changed; reinstall")
		}
	}
	return nil
}
func extract(body io.Reader, dir string, r Release) error {
	const maxSize = 128 << 20
	tmp := filepath.Join(dir, "download")
	f, e := os.OpenFile(tmp, os.O_CREATE|os.O_EXCL|os.O_RDWR, 0600)
	if e != nil {
		return e
	}
	defer os.Remove(tmp)
	defer f.Close()
	h := sha256.New()
	n, e := io.Copy(io.MultiWriter(f, h), io.LimitReader(body, maxSize+1))
	if e != nil || n > maxSize || hex.EncodeToString(h.Sum(nil)) != r.SHA256 {
		return errors.New("archive size or SHA-256 mismatch")
	}
	if r.Raw {
		if n == 0 || r.Files["core"] != "core" || len(r.Files) != 1 {
			return errors.New("invalid raw release")
		}
		if e = f.Chmod(0700); e != nil {
			return e
		}
		if e = os.Rename(tmp, filepath.Join(dir, "core")); e != nil {
			return e
		}
		b, _ := json.Marshal(map[string]string{"archive": r.SHA256, "core": r.SHA256})
		return os.WriteFile(filepath.Join(dir, "manifest.json"), b, 0600)
	}
	if _, e = f.Seek(0, 0); e != nil {
		return e
	}
	gz, e := gzip.NewReader(f)
	if e != nil {
		return e
	}
	defer gz.Close()
	tr := tar.NewReader(io.LimitReader(gz, 512<<20))
	hashes := map[string]string{"archive": r.SHA256}
	for {
		a, e := tr.Next()
		if e == io.EOF {
			break
		}
		if e != nil {
			return e
		}
		name, ok := r.Files[strings.TrimPrefix(a.Name, "./")]
		if !ok {
			continue
		}
		if !filepath.IsLocal(name) || a.Typeflag != tar.TypeReg || a.Size <= 0 || a.Size > maxSize || hashes[name] != "" {
			return errors.New("invalid archive member")
		}
		dest := filepath.Join(dir, name)
		if e = os.MkdirAll(filepath.Dir(dest), 0700); e != nil {
			return e
		}
		out, e := os.OpenFile(dest, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0700)
		if e != nil {
			return e
		}
		h.Reset()
		_, e = io.CopyN(io.MultiWriter(out, h), tr, a.Size)
		ce := out.Close()
		if e != nil || ce != nil {
			return errors.New("extract failed")
		}
		hashes[name] = hex.EncodeToString(h.Sum(nil))
	}
	if len(hashes) != len(r.Files)+1 || hashes["core"] == "" {
		return errors.New("release missing executable")
	}
	b, _ := json.Marshal(hashes)
	return os.WriteFile(filepath.Join(dir, "manifest.json"), b, 0600)
}
func (m *Manager) Install(ctx context.Context, kind, v string, client *http.Client, remove bool) error {
	if hostVPN(kind) {
		return errors.New("VPN packages are installed by the Linux administrator")
	}
	if kind == "tor" {
		return errors.New("Tor is managed by the host package manager")
	}
	if runtime.GOOS != "linux" {
		return errors.New("Linux required")
	}
	r, e := find(kind, v)
	if e != nil {
		return e
	}
	dest := m.bin(kind, v)
	m.mu.Lock()
	if m.closed || m.busy[dest] {
		m.mu.Unlock()
		return errors.New("manager unavailable or release busy")
	}
	if remove {
		defer m.mu.Unlock()
		if kind == "telemt" && v == m.telegramVersion() {
			return errors.New("deactivate Telemt before uninstalling")
		}
		for _, i := range m.instances {
			if m.bin(i.Kind, i.Version) == dest || i.Previous != "" && m.bin(i.Kind, i.Previous) == dest {
				return errors.New("version still assigned or reserved for rollback")
			}
		}
		return os.RemoveAll(dest)
	}
	if _, e = os.Stat(dest); e == nil {
		if verify(dest, r) == nil {
			m.mu.Unlock()
			return nil
		}
		for name, i := range m.instances {
			if m.bin(i.Kind, i.Version) == dest && m.jobs[name].alive() {
				m.mu.Unlock()
				return errors.New("stop all instances of the damaged release before repairing")
			}
		}
		// A failed download never leaves an executable marked as installed.
		if e = os.RemoveAll(dest); e != nil {
			m.mu.Unlock()
			return e
		}
	}
	m.busy[dest] = true
	m.mu.Unlock()
	defer func() { m.mu.Lock(); delete(m.busy, dest); m.mu.Unlock() }()
	ctx, cancel := context.WithTimeout(ctx, 5*time.Minute)
	defer cancel()
	req, e := http.NewRequestWithContext(ctx, "GET", r.URL, nil)
	if e != nil {
		return e
	}
	var resp *http.Response
	if strings.HasPrefix(kind, "dnstt-") {
		resp, e = m.dnsttArchive(ctx, r)
	} else {
		if req.URL.Scheme != "https" || req.URL.Host != "github.com" {
			return errors.New("unexpected release origin")
		}
		resp, e = client.Do(req)
	}
	if e != nil {
		return e
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return fmt.Errorf("download HTTP %d", resp.StatusCode)
	}
	parent := filepath.Dir(dest)
	if e = os.MkdirAll(parent, 0700); e != nil {
		return e
	}
	stage, e := os.MkdirTemp(parent, ".install-")
	if e != nil {
		return e
	}
	defer os.RemoveAll(stage)
	if e = extract(resp.Body, stage, r); e != nil {
		return e
	}
	return os.Rename(stage, dest)
}
