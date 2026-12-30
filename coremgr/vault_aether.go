package coremgr

import (
	"bytes"
	"os"
	"path/filepath"
	"slices"
	"time"
)

// v2.5.0 aether/src/provision.rs. Only the CLI's managed identity files.
// Keep the process's existing Psiphon data directory and helper paths.
var aetherIDs = []string{"aether.toml", "aether-secondary.toml", "aether-masque.toml", "aether-masque-secondary.toml", "aether-masque-gool.toml"}

// v2.5.0 aether/src/lastconn.rs, for --quick-reconnect. Gateway addresses, SNI
// and transport only, no keys. Aether writes them with the default umask.
var aetherLast = []string{"aether-lastconn.toml", "aether-masque-lastconn.toml"}

// Best effort. Without these files Aether scans for a gateway again.
func copyAetherLast(from, to string) {
	for _, file := range aetherLast {
		path := filepath.Join(from, file)
		info, err := os.Lstat(path)
		if err != nil || !info.Mode().IsRegular() || info.Size() == 0 || info.Size() > 64<<10 {
			continue
		}
		raw, err := os.ReadFile(path)
		if err != nil {
			continue
		}
		if old, err := os.ReadFile(filepath.Join(to, file)); err != nil || !bytes.Equal(old, raw) {
			_, _ = dnsPrivateFile(to, file, raw)
		}
	}
}

func (v *providerVault) readIdentity(dir, name, file string) ([]byte, error) {
	raw, err := readPrivate(filepath.Join(dir, file+".vault"), 1<<20)
	if err != nil {
		return nil, err
	}
	data, err := v.Open(nil, nil, raw, []byte(name+":"+file))
	if err != nil {
		return nil, errVault
	}
	return data, nil
}
func (v *providerVault) writeIdentity(dir, name, file string, b []byte) error {
	data := v.Seal(nil, nil, b, []byte(name+":"+file))
	return durableCheckpoint(dir, file+".vault", data)
}
func (m *Manager) migrateAether(i Instance) error {
	dir, err := m.providerDir(i)
	if err != nil {
		return err
	}
	for _, file := range aetherIDs {
		path := filepath.Join(dir, file)
		raw, err := readPrivate(path, 512<<10)
		if os.IsNotExist(err) {
			continue
		}
		if err != nil {
			return err
		}
		if err = m.vault.writeIdentity(dir, i.Name, file, raw); err != nil {
			return err
		}
		restored, err := m.vault.readIdentity(dir, i.Name, file)
		if err != nil || !bytes.Equal(restored, raw) {
			return errVault
		}
		if err = os.Remove(path); err != nil {
			return err
		}
	}
	return nil
}

func (m *Manager) launchAether(i Instance, dir, bin string, c *child) (Launch, error) {
	spec, err := prepareAether(i, dir, bin)
	if err != nil || i.Options["mode"] == "psiphon" {
		return spec, err
	}
	if err = m.ensureVault(false); err != nil {
		return Launch{}, err
	}
	// New reports a failed migration but keeps going. Never register a second device over an unread identity.
	if err = m.migrateAether(i); err != nil {
		return Launch{}, err
	}
	idx := slices.Index(spec.Args, "--config")
	if idx < 0 || idx+1 >= len(spec.Args) {
		return Launch{}, errVault
	}
	tmp, err := m.workspace("aether-")
	if err != nil {
		return Launch{}, err
	}
	current := map[string][]byte{}
	for _, file := range aetherIDs {
		raw, err := m.vault.readIdentity(dir, i.Name, file)
		if os.IsNotExist(err) {
			continue
		}
		if err == nil {
			_, err = dnsPrivateFile(tmp, file, raw)
		}
		if err != nil {
			os.RemoveAll(tmp)
			return Launch{}, err
		}
		current[file] = raw
	}
	copyAetherLast(dir, tmp)
	spec.Args[idx+1] = filepath.Join(tmp, "aether.toml")
	spec.cleanup = c.watchVault(tmp, func() error {
		copyAetherLast(tmp, dir)
		for _, file := range aetherIDs {
			raw, err := readPrivate(filepath.Join(tmp, file), 512<<10)
			if os.IsNotExist(err) {
				continue
			}
			if err != nil {
				return err
			}
			if bytes.Equal(current[file], raw) {
				continue
			}
			if err = m.vault.writeIdentity(dir, i.Name, file, raw); err != nil {
				return err
			}
			current[file] = raw
		}
		return nil
	})
	return spec, nil
}

// Only the running CLI sees private plaintext files on tmpfs. Checkpoint
// changed state periodically and again before removing its workspace.
func (c *child) watchVault(tmp string, save func() error) func() {
	stop, done := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(done)
		ticker := time.NewTicker(5 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-stop:
				c.checkpointFailed.Store(save() != nil)
				return
			case <-ticker.C:
				c.checkpointFailed.Store(save() != nil)
			}
		}
	}()
	return func() { close(stop); <-done; os.RemoveAll(tmp) }
}
