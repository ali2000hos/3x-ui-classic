package coremgr

import (
	"context"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

func telegramReleases(platform, arch string) []Release {
	if platform != "linux" {
		return nil
	}
	cpu := map[string]string{"amd64": "x86_64", "arm64": "aarch64"}[arch]
	if cpu == "" {
		return nil
	}
	var out []Release
	for _, p := range [][3]string{
		{"3.5.18", "3774b24892b3bbde1da573601d57886fcaeb05b939ad013728376abccc3ad352", "0b596d015418e9421be62e0f079f0d863474f55c9599206336248a7ff406065b"},
		{"3.5.17", "f1591635849e0aad31f147692b21726da2f49499aae3ece79f8760c92925133a", "c80b0159b41cf410b2a87cf62676d67a16a537bd7207602b60dd9ce56e14d1f6"},
	} {
		digest := p[1]
		if arch == "arm64" {
			digest = p[2]
		}
		out = append(out, Release{Version: p[0], URL: "https://github.com/telemt/telemt/releases/download/" + p[0] + "/telemt-" + cpu + "-linux-musl.tar.gz", SHA256: digest, Files: map[string]string{"telemt": "core"}})
	}
	return out
}
func init() {
	Register(Driver{Kind: "telemt", Title: "Telemt · Telegram", Notice: "Linux amd64 / arm64. Activate a verified build here. Each enabled MTProto inbound supplies one instance. Switching restarts Telegram sessions.", Releases: telegramReleases(runtime.GOOS, runtime.GOARCH), Validate: func(Instance) error { return errors.New("use MTProto inbounds") }, Proxy: func(Instance) bool { return false }})
}
func (m *Manager) telegramVersion() string {
	data, _ := os.ReadFile(filepath.Join(m.root, "telemt.version"))
	return strings.TrimSpace(string(data))
}

// Any previously installed, verified pin can be selected again.
func (m *Manager) SelectTelegram(version string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.selectTelegram(version)
}

// Calling code holds m.mu.
func (m *Manager) selectTelegram(version string) error {
	if m.closed {
		return errors.New("core manager closed")
	}
	if version != "" {
		if _, err := m.telegramPath(version); err != nil {
			return err
		}
	}
	if err := os.MkdirAll(m.root, 0700); err != nil {
		return err
	}
	file := filepath.Join(m.root, "telemt.version")
	tmp, err := os.CreateTemp(m.root, ".version-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	_, err = tmp.WriteString(version)
	if e := tmp.Close(); err == nil {
		err = e
	}
	if err != nil {
		return err
	}
	return os.Rename(tmp.Name(), file)
}

// TelegramUndecided reports that no version was ever selected or turned off, as
// after an upgrade from the panel that ran its own Telegram program.
func (m *Manager) TelegramUndecided() bool {
	_, err := os.Lstat(filepath.Join(m.root, "telemt.version"))
	return errors.Is(err, os.ErrNotExist)
}

// TelegramAvailable reports whether this platform has a pinned release.
func (m *Manager) TelegramAvailable() bool { return len(drivers["telemt"].Releases) > 0 }

// DefaultTelegram installs the newest pin and selects it, unless an administrator
// decides in the meantime.
func (m *Manager) DefaultTelegram(ctx context.Context, client *http.Client) error {
	if !m.TelegramAvailable() {
		return errors.New("Telemt has no release for this platform")
	}
	version := drivers["telemt"].Releases[0].Version
	if err := m.Install(ctx, "telemt", version, client, false); err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.TelegramUndecided() {
		return nil
	}
	return m.selectTelegram(version)
}
func (m *Manager) telegramPath(v string) (string, error) {
	r, e := find("telemt", v)
	if e != nil {
		return "", e
	}
	dir := m.bin("telemt", v)
	if e = verify(dir, r); e != nil {
		return "", e
	}
	return filepath.Join(dir, "core"), nil
}

// TelegramDir holds every installed version.
func (m *Manager) TelegramDir() string { return m.bin("telemt", "") }

func (m *Manager) TelegramBinary() (string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
		return "", errors.New("core manager closed")
	}
	if m.paused("telemt") {
		return "", nil
	}
	v := m.telegramVersion()
	if v == "" {
		return "", nil
	}
	return m.telegramPath(v)
}
