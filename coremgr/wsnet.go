package coremgr

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"time"
)

// These are revisions of the login helper, all built with the same SDK.
var wsVersions = []string{windSessionVersion, windWGVersion, "1.5.51-2", "1.5.51-1"}
var wsBundle fs.FS
var wsArchive string
var wsHash, wsLoader string
var wsPins map[string]string

const wsStateFile = "wsnet.json"

type wsSelection struct{ Active, Previous string }
type WSNetStatus struct {
	Versions, Installed []string
	Active, Previous    string
	Invalid, Busy       bool
}

func wsRelease(v string) (Release, bool) {
	if wsBundle == nil || !slices.Contains(wsVersions, v) {
		return Release{}, false
	}
	r := Release{Version: v, SHA256: wsHash, Files: map[string]string{}}
	for name := range wsPins {
		if strings.HasPrefix(name, "core-") {
			_, revision, _ := strings.Cut(v, "-")
			if name == "core-"+revision {
				r.Files[name] = "core"
			}
		} else {
			r.Files[name] = name
		}
	}
	return r, true
}

func (m *Manager) wsSelection() (wsSelection, error) {
	var s wsSelection
	// Without a bundle only the manual helper can run. Keep the file for a later bundled build.
	if wsBundle == nil {
		return s, nil
	}
	b, err := os.ReadFile(filepath.Join(m.root, wsStateFile))
	if os.IsNotExist(err) {
		return s, nil
	}
	if err != nil || json.Unmarshal(b, &s) != nil || s.Active == "" {
		return wsSelection{}, errors.New("invalid WSNet state")
	}
	if s.Active == "manual" {
		s.Active = ""
	}
	return s, nil
}

func wsValid(dir string, r Release, full bool) bool {
	if !filepath.IsAbs(dir) || strings.ContainsAny(dir, ":;$") {
		return false
	}
	info, err := os.Lstat(dir)
	if err != nil || !info.IsDir() || info.Mode().Perm()&0077 != 0 {
		return false
	}
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) != len(r.Files)+1 {
		return false
	}
	for src, dst := range r.Files {
		path := filepath.Join(dir, dst)
		fi, err := os.Lstat(path)
		if err != nil || !fi.Mode().IsRegular() || fi.Mode().Perm()&0077 != 0 || fi.Size() == 0 || (dst == wsLoader && fi.Mode().Perm()&0100 == 0) {
			return false
		}
		if full {
			h, err := digest(path)
			if err != nil || h != wsPins[src] {
				return false
			}
		}
	}
	return true
}

func (m *Manager) markWSInvalid(v string) {
	if m.wsInvalid == nil {
		m.wsInvalid = make(map[string]bool)
	}
	m.wsInvalid[v] = true
}

func (m *Manager) WSNetStatus() (WSNetStatus, bool) {
	var w WSNetStatus
	if wsBundle != nil {
		w.Versions = wsVersions
	}
	if !m.windLogin.TryLock() {
		w.Busy = true
		return w, false
	}
	defer m.windLogin.Unlock()
	w.Busy = m.windLogin.current != nil
	s, err := m.wsSelection()
	w.Active, w.Previous = s.Active, s.Previous
	w.Invalid = err != nil || s.Active != ""
	for _, v := range w.Versions {
		r, _ := wsRelease(v)
		if !m.wsInvalid[v] && wsValid(m.bin("wsnet", v), r, false) {
			w.Installed = append(w.Installed, v)
			if v == s.Active {
				w.Invalid = false
			}
		}
	}
	return w, !w.Invalid && (s.Active != "" || WindscribeLoginAvailable())
}

func wsCommand(ctx context.Context, dir string, args ...string) *exec.Cmd {
	return exec.CommandContext(ctx, filepath.Join(dir, wsLoader), append([]string{"--inhibit-cache", "--library-path", dir, filepath.Join(dir, "core")}, args...)...)
}

func wsCheck(ctx context.Context, dir string, r Release) error {
	bad := errors.New("WSNet verification failed; check the architecture, executable permissions and disk")
	if !wsValid(dir, r, true) {
		return bad
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	tmp, err := os.MkdirTemp("/dev/shm", "wsnet-check-")
	if err != nil {
		return bad
	}
	defer os.RemoveAll(tmp)
	cmd := wsCommand(ctx, dir, "--check")
	cmd.Dir = tmp
	cmd.Env = []string{"HOME=" + tmp, "TMPDIR=" + tmp, "LANG=C"}
	isolate(cmd)
	// Revision 1 predates --check and rejects empty input before any login.
	cmd.Stdin = strings.NewReader("{}\n")
	var out bytes.Buffer
	cmd.Stdout = &out
	err = cmd.Run()
	if ctx.Err() != nil {
		return bad
	}
	var v struct{ Step string }
	if json.Unmarshal(out.Bytes(), &v) != nil {
		return bad
	}
	if r.Version == "1.5.51-1" && cmd.ProcessState != nil && cmd.ProcessState.ExitCode() == 1 && v.Step == "failed" {
		return nil
	}
	if err != nil || v.Step != "ready" {
		return bad
	}
	return nil
}

// Share the sign-in lock so a pending challenge never crosses a helper change.
func (m *Manager) ChangeWSNet(ctx context.Context, v string, rollback bool) error {
	busy := errors.New("finish Windscribe sign-in or the current change first")
	if !m.windLogin.TryLock() {
		return busy
	}
	defer m.windLogin.Unlock()
	m.mu.Lock()
	closed := m.closed
	m.mu.Unlock()
	if closed || m.windLogin.current != nil {
		return busy
	}
	old, err := m.wsSelection()
	if err != nil {
		return err
	}
	if rollback && (old.Previous == "" || v != old.Previous) {
		return errors.New("WSNet rollback target changed")
	}
	if v == "manual" && rollback {
		if !windManualValid() {
			return errWindLogin
		}
	} else {
		r, ok := wsRelease(v)
		if !ok {
			return errors.New("unsupported WSNet version or platform")
		}
		dir := m.bin("wsnet", v)
		if !wsValid(dir, r, true) {
			m.markWSInvalid(v)
			if rollback {
				return errors.New("repair the previous WSNet version before rollback")
			}
			if err = m.installWSNet(ctx, dir, r); err != nil {
				return err
			}
		} else if err = wsCheck(ctx, dir, r); err != nil {
			return err
		}
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	next := wsSelection{Active: v, Previous: old.Active}
	if v == old.Active {
		next.Previous = old.Previous
	} else if old.Active == "" && windManualValid() {
		next.Previous = "manual"
	}
	if err = m.writeState(wsStateFile, next); err != nil {
		return err
	}
	delete(m.wsInvalid, v)
	return nil
}

func (m *Manager) installWSNet(ctx context.Context, dir string, r Release) error {
	parent := filepath.Dir(dir)
	if err := os.MkdirAll(parent, 0700); err != nil {
		return err
	}
	stage, err := os.MkdirTemp(parent, ".install-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(stage)
	archive, err := wsBundle.Open(wsArchive)
	if err != nil {
		return err
	}
	defer archive.Close()
	if err = extract(archive, stage, r); err != nil {
		return err
	}
	if err = wsCheck(ctx, stage, r); err != nil {
		return err
	}
	// Only replace an invalid installation after its replacement passes the check.
	if _, e := os.Lstat(dir); os.IsNotExist(e) {
		return os.Rename(stage, dir)
	}
	damaged := stage + ".damaged"
	if err = os.Rename(dir, damaged); err != nil {
		return err
	}
	if err = os.Rename(stage, dir); err != nil {
		return errors.Join(err, os.Rename(damaged, dir))
	}
	return os.RemoveAll(damaged)
}
