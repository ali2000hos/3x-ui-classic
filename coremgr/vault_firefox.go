package coremgr

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"time"
)

// Arman rotates OAuth credentials independently of the imported profile.
// Bind each checkpoint to its original account and never reuse it on re-import.
type firefoxCheckpoint struct {
	Import           string
	Profile, Account []byte
}

const armanDir = "arman/accounts/000000000001"

func (m *Manager) providerDir(i Instance) (string, error) {
	dir := filepath.Join(m.root, "data", i.Name)
	for _, d := range []string{filepath.Dir(dir), dir} {
		info, err := os.Lstat(d)
		if os.IsNotExist(err) {
			break
		}
		if err != nil {
			return "", err
		}
		if !info.IsDir() || info.Mode().Perm()&0022 != 0 {
			return "", errUnsafe(d)
		}
	}
	return dir, nil
}
func (m *Manager) firefoxStore(i Instance) (string, firefoxCheckpoint, error) {
	dir, err := m.providerDir(i)
	if err != nil {
		return "", firefoxCheckpoint{}, err
	}
	profile, err := firefoxProfile(i)
	return dir, firefoxCheckpoint{Profile: profile, Import: fmt.Sprintf("%x", sha256.Sum256(profile))}, err
}
func readArman(dir, marker string) (firefoxCheckpoint, error) {
	account := filepath.Join(dir, armanDir)
	var s firefoxCheckpoint
	s.Import = marker
	raw, err := readPrivate(filepath.Join(account, "credentials.json"), 16384)
	if err != nil {
		return s, err
	}
	if s.Profile, err = firefoxCredentials(string(raw)); err != nil {
		return s, err
	}
	s.Account, err = readPrivate(filepath.Join(account, "account.json"), 64<<10)
	if err != nil {
		return s, err
	}
	var meta struct{ ID string }
	if json.Unmarshal(s.Account, &meta) != nil || meta.ID != "000000000001" {
		return s, errVault
	}
	return s, nil
}
func (v *providerVault) checkpoint(dir, name string, s firefoxCheckpoint) error {
	data, err := json.Marshal(s)
	if err != nil {
		return err
	}
	b := v.Seal(nil, nil, data, []byte("arman:"+name))
	return durableCheckpoint(dir, "arman.vault", b)
}
func (m *Manager) firefoxCurrent(i Instance) (firefoxCheckpoint, error) {
	dir, profile, err := m.firefoxStore(i)
	if err != nil {
		return profile, err
	}
	b, err := readPrivate(filepath.Join(dir, "arman.vault"), 128<<10)
	if os.IsNotExist(err) {
		return profile, nil
	}
	if err != nil || m.vault == nil {
		return profile, errVault
	}
	data, err := m.vault.Open(nil, nil, b, []byte("arman:"+i.Name))
	var s firefoxCheckpoint
	if err != nil || json.Unmarshal(data, &s) != nil {
		return profile, errVault
	}
	if s.Import != profile.Import {
		return profile, nil
	}
	return s, nil
}

type FirefoxUsage struct {
	Unlimited bool      `json:"unlimited"`
	Limit     int64     `json:"limit_bytes"`
	Remaining int64     `json:"remaining_bytes"`
	Checked   time.Time `json:"checked_at"`
	Reset     time.Time `json:"reset_at,omitzero"`
}

func (m *Manager) firefoxStatus(i Instance) (int64, *FirefoxUsage) {
	s, err := m.firefoxCurrent(i)
	var t firefoxTokens
	if err != nil || json.Unmarshal(s.Profile, &t) != nil {
		return 0, nil
	}
	var expires int64
	if t.Access != "" {
		expires = t.Obtained.Unix() + int64(t.Expires)
	}
	var a struct{ Usage *FirefoxUsage }
	if json.Unmarshal(s.Account, &a) != nil || a.Usage == nil {
		return expires, nil
	}
	u := a.Usage
	now := time.Now()
	if u.Checked.IsZero() || u.Checked.After(now) || !u.Reset.IsZero() && !now.Before(u.Reset) || u.Limit < 0 || u.Remaining < 0 || !u.Unlimited && (u.Limit == 0 || u.Remaining > u.Limit) {
		return expires, nil
	}
	return expires, u
}

func (m *Manager) migrateFirefox(i Instance) error {
	dir := filepath.Join(m.root, "data", i.Name)
	base := filepath.Join(dir, "arman")
	if _, err := os.Lstat(base); os.IsNotExist(err) {
		return nil
	}
	dir, _, err := m.firefoxStore(i)
	if err != nil {
		return err
	}
	for _, d := range []string{"arman", "arman/accounts", armanDir} {
		info, err := os.Lstat(filepath.Join(dir, d))
		if os.IsNotExist(err) {
			return nil
		}
		if err != nil {
			return err
		}
		if !info.IsDir() || info.Mode().Perm()&0077 != 0 {
			return errUnsafe(filepath.Join(dir, d))
		}
	}
	account := filepath.Join(dir, armanDir)
	file := filepath.Join(account, "credentials.json")
	if _, err := os.Lstat(file); !os.IsNotExist(err) {
		marker, err := readPrivate(filepath.Join(base, "import.sha256"), 64)
		if err != nil {
			return err
		}
		if len(marker) != 64 {
			return errVault
		}
		s, err := readArman(dir, string(marker))
		if err != nil {
			return err
		}
		if err = m.vault.checkpoint(dir, i.Name, s); err != nil {
			return err
		}
		if _, err = m.firefoxCurrent(i); err != nil {
			return err
		}
		if err = os.Remove(file); err != nil {
			return err
		}
	} else if _, err := os.Lstat(filepath.Join(dir, "arman.vault")); err != nil {
		return nil
	}
	// Resume interrupted cleanup. Never remove unrelated files under the old path.
	for _, file := range []string{filepath.Join(account, "account.json"), filepath.Join(base, "import.sha256"), filepath.Join(base, "config.json")} {
		if err = os.Remove(file); err != nil && !os.IsNotExist(err) {
			return err
		}
	}
	for _, path := range []string{account, filepath.Dir(account), base} {
		_ = os.Remove(path)
	}
	return nil
}

func (m *Manager) launchFirefox(i Instance, dir string, c *child) (Launch, error) {
	if err := m.ensureVault(false); err != nil {
		return Launch{}, err
	}
	// New reports a failed migration but keeps going. Never fall back to the older imported token.
	if err := m.migrateFirefox(i); err != nil {
		return Launch{}, err
	}
	current, err := m.firefoxCurrent(i)
	if err != nil {
		return Launch{}, err
	}
	tmp, err := m.workspace("arman-runtime-")
	if err != nil {
		return Launch{}, err
	}
	i.Options = maps.Clone(i.Options)
	i.Options["profile"] = string(current.Profile)
	spec, err := prepareFirefox(i, tmp, "")
	if err == nil && len(current.Account) > 0 {
		_, err = dnsPrivateFile(filepath.Join(tmp, armanDir), "account.json", current.Account)
	}
	if err == nil {
		// A file in place of logs/ keeps Arman's daily logs, up to 10 MiB each, out of RAM.
		err = os.WriteFile(filepath.Join(tmp, "arman", "logs"), nil, 0600)
	}
	if err != nil {
		os.RemoveAll(tmp)
		return Launch{}, err
	}
	spec.cleanup = c.watchVault(tmp, func() error {
		next, err := readArman(tmp, current.Import)
		if err != nil {
			return err
		}
		if bytes.Equal(next.Profile, current.Profile) && bytes.Equal(next.Account, current.Account) {
			return nil
		}
		if err = m.vault.checkpoint(dir, i.Name, next); err != nil {
			return err
		}
		current = next
		return nil
	})
	return spec, nil
}
