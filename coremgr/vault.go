package coremgr

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

const providerKey = "provider.key"
const vaultField = "$vpn-v1"

var errVault = errors.New("invalid or missing VPN vault key or encrypted profile; restore matching cores/provider.key and instances.json from a trusted backup")

type providerVault struct {
	cipher.AEAD
	fingerprint [32]byte
}

// Name the path so an administrator can fix its owner or mode.
func errUnsafe(path string) error {
	return fmt.Errorf("unsafe type, mode or size: %s. It must be private to the panel (files 0600, directories 0700) and not a link", path)
}

func protected(i Instance) bool {
	return i.Kind == VPN || i.Kind == "firefox" || i.Kind == "aether"
}

// Read only a private regular file, never a link or a device.
func readPrivate(path string, limit int64) ([]byte, error) {
	fi, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() || fi.Mode().Perm()&0077 != 0 || fi.Size() > limit {
		return nil, errUnsafe(path)
	}
	return os.ReadFile(path)
}

// Publish only a fully written key and never replace an existing one.
func createProviderKey(root string) error {
	if err := os.MkdirAll(root, 0700); err != nil {
		return err
	}
	// The data directory may be a link to a larger disk. Check its target.
	d, err := os.Stat(root)
	if err != nil {
		return err
	}
	if !d.IsDir() || d.Mode().Perm()&0022 != 0 {
		return errUnsafe(root)
	}
	f, err := os.CreateTemp(root, ".provider-key-")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	var key [32]byte
	rand.Read(key[:])
	if _, err = f.Write(key[:]); err == nil {
		err = f.Sync()
	}
	if e := f.Close(); err == nil {
		err = e
	}
	if err != nil {
		return err
	}
	if err = os.Link(f.Name(), filepath.Join(root, providerKey)); err != nil && !os.IsExist(err) {
		return err
	}
	dir, err := os.Open(root)
	if err != nil {
		return err
	}
	defer dir.Close()
	return dir.Sync()
}

func newProviderVault(key []byte) (*providerVault, error) {
	if len(key) != 32 {
		return nil, errVault
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, errVault
	}
	aead, err := cipher.NewGCMWithRandomNonce(block)
	if err != nil {
		return nil, errVault
	}
	return &providerVault{aead, sha256.Sum256(key)}, nil
}

// Under Manager.mu or before publishing the manager. Do not silently rotate a
// deleted or replaced key while the process still has decrypted state in RAM.
func (m *Manager) ensureVault(create bool) error {
	path := filepath.Join(m.root, providerKey)
	key, err := readPrivate(path, 32)
	if os.IsNotExist(err) && create && m.vault == nil {
		if err = createProviderKey(m.root); err != nil {
			return err
		}
		key, err = readPrivate(path, 32)
	}
	if err != nil {
		return errVault
	}
	if m.vault != nil {
		if sha256.Sum256(key) != m.vault.fingerprint {
			return errVault
		}
		return nil
	}
	m.vault, err = newProviderVault(key)
	return err
}

func profileAAD(i Instance) []byte {
	i.Options = nil
	b, _ := json.Marshal(i)
	return b
}

func (v *providerVault) open(i *Instance) error {
	raw, err := base64.StdEncoding.DecodeString(i.Options[vaultField])
	if err != nil || len(i.Options) != 1 {
		return errVault
	}
	plain, err := v.Open(nil, nil, raw, profileAAD(*i))
	if err != nil {
		return errVault
	}
	i.Options = nil
	if json.Unmarshal(plain, &i.Options) != nil {
		return errVault
	}
	return nil
}

func (m *Manager) openProfiles(list []Instance) (bool, error) {
	migrate := false
	for n, i := range list {
		if _, ok := i.Options[vaultField]; ok {
			if !protected(i) || (m.vault == nil && m.ensureVault(false) != nil) || m.vault.open(&list[n]) != nil {
				return false, errVault
			}
		} else if protected(i) {
			migrate = true
		}
	}
	return migrate, nil
}

// list is a private copy. Never replace the live Options maps with ciphertext.
func (m *Manager) saveProfiles(list []Instance) error {
	checked := false
	for n, i := range list {
		if !protected(i) {
			continue
		}
		if !checked {
			if err := m.ensureVault(true); err != nil {
				return err
			}
			checked = true
		}
		plain, err := json.Marshal(i.Options)
		if err != nil {
			return errVault
		}
		raw := m.vault.Seal(nil, nil, plain, profileAAD(i))
		list[n].Options = map[string]string{vaultField: base64.StdEncoding.EncodeToString(raw)}
	}
	return m.writeState("instances.json", list)
}

// ProviderBackupKey verifies the exact snapshot before exporting the key.
// A missing or mismatched key must not turn a full backup into an unusable one.
func ProviderBackupKey(base *os.Root, state []byte) ([]byte, error) {
	var list []Instance
	if json.Unmarshal(state, &list) != nil {
		return nil, errVault
	}
	var v *providerVault
	var key []byte
	for _, i := range list {
		if !protected(i) {
			continue
		}
		if v == nil {
			const path = "cores/" + providerKey
			fi, err := base.Lstat(path)
			if err != nil || !fi.Mode().IsRegular() || fi.Mode().Perm()&0077 != 0 || fi.Size() != 32 {
				return nil, errVault
			}
			if key, err = base.ReadFile(path); err != nil {
				return nil, errVault
			}
			if v, err = newProviderVault(key); err != nil {
				return nil, errVault
			}
		}
		if v.open(&i) != nil {
			return nil, errVault
		}
	}
	return key, nil
}

// Do not remove the legacy plaintext until both the checkpoint and its
// directory entry have reached storage.
func durableCheckpoint(dir, file string, data []byte) error {
	path, err := dnsPrivateFile(dir, file, data)
	if err != nil {
		return err
	}
	for _, name := range []string{path, dir} {
		f, err := os.Open(name)
		if err != nil {
			return err
		}
		err = f.Sync()
		f.Close()
		if err != nil {
			return err
		}
	}
	return nil
}
