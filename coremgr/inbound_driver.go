package coremgr

import (
	"errors"
	"maps"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// Inbound-driven jobs never persist a second copy of the account database.
const ServerKind = TrustTunnelServer
const serverPrefix = "inbound-tt-"

func ServerName(id int) string    { return serverPrefix + strconv.Itoa(id) }
func accountServer(k string) bool { return k == ServerKind || k == MieruServer }
func matchesServer(i Instance) bool {
	if i.Kind == MieruServer {
		id, e := strconv.Atoi(strings.TrimPrefix(i.Name, "inbound-mi-"))
		return e == nil && id >= 0 && i.Name == MieruName(id)
	}
	return i.Kind == ServerKind && reservedServerName(i.Name)
}
func reservedServerName(name string) bool {
	id, err := strconv.Atoi(strings.TrimPrefix(name, serverPrefix))
	return err == nil && id >= 0 && name == ServerName(id)
}

func (m *Manager) CheckServer(i Instance) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed || !matchesServer(i) {
		return errors.New("invalid server")
	}
	if old, ok := m.instances[i.Name]; ok && old.Kind != i.Kind {
		return errors.New("reserved instance name in use")
	}
	if err := m.validate(i); err != nil {
		return err
	}
	r, err := find(i.Kind, i.Version)
	if err != nil {
		return err
	}
	if verify(m.bin(i.Kind, i.Version), r) != nil {
		return errors.New("install the selected server version in Core Manager first")
	}
	if i.Kind == MieruServer {
		return mieruConfined(landlockABI())
	}
	return nil
}

// ServerEpoch changes on every successful start, including automatic recovery.
func (m *Manager) ServerEpoch(name string) (int64, int) {
	m.mu.Lock()
	defer m.mu.Unlock()
	i := m.instances[name]
	c := m.jobs[name]
	if !accountServer(i.Kind) || c == nil || !c.alive() {
		return 0, 0
	}
	port, _ := strconv.Atoi(i.Options["metricsPort"])
	return c.started.UnixNano(), port
}
func (m *Manager) SyncServer(i Instance, force bool) error {
	if !matchesServer(i) || i.Name == ServerName(0) || i.Name == MieruName(0) {
		return errors.New("invalid server")
	}
	return m.syncInbound(i, force)
}
func (m *Manager) syncInbound(i Instance, force bool) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
		return errors.New("invalid server")
	}
	old, ok := m.instances[i.Name]
	if ok && old.Kind != i.Kind {
		return errors.New("reserved instance name in use")
	}
	c := m.jobs[i.Name]
	if ok && !force && (i.Enabled || c != nil && c.failures == 0) && old.Port == i.Port && old.Enabled == i.Enabled && old.Version == i.Version && old.Previous == i.Previous && maps.Equal(old.Options, i.Options) {
		if i.Kind == ServerKind && c != nil {
			reloadTrustTLS(i, filepath.Join(m.root, "data", i.Name), c)
		}
		return nil
	}
	if c == nil {
		c = &child{}
		m.jobs[i.Name] = c
	} else {
		c.stop()
	}
	// Never fall back to an old user list after revocation.
	i.Options = maps.Clone(i.Options)
	i.AutoRestart = true
	m.instances[i.Name] = i
	// Remove credentials before changing the account list, even if the
	// replacement launch later fails validation or the port is occupied.
	if i.Kind == MieruServer {
		dir := filepath.Join(m.root, "data", i.Name)
		if _, err := os.Lstat(dir); !os.IsNotExist(err) && !trustedVPNDir(dir) {
			return errors.New("unsafe Mieru directory")
		}
		if err := os.Remove(filepath.Join(dir, "mieru.json")); err != nil && !os.IsNotExist(err) {
			return errors.New("cannot remove old Mieru credentials")
		}
	}
	if i.Kind == ServerKind {
		path := filepath.Join(m.root, "data", i.Name, "credentials.toml")
		if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
			c.failed("cannot remove old TrustTunnel credentials")
			return errors.New("cannot remove old TrustTunnel credentials")
		}
	}
	if !i.Enabled || m.paused(i.Kind) {
		c.event("stopped by inbound policy")
		return nil
	}
	if e := m.validate(i); e != nil {
		c.failed("invalid inbound configuration")
		return e
	}
	wait, e := m.launch(i, c)
	current := true
	if e == nil {
		e, current = m.settle(i, c, wait)
	}
	if !current && e == nil {
		e = errors.New(i.Kind + " was stopped while starting")
	} else if current && e != nil {
		c.failed(i.Kind + " launch failed")
	}
	return e
}
func (m *Manager) PruneServers(keep map[string]bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for name, i := range m.instances {
		if !accountServer(i.Kind) || keep[name] {
			continue
		}
		m.jobs[name].stop()
		delete(m.jobs, name)
		delete(m.instances, name)
		if valid.MatchString(name) {
			_ = os.RemoveAll(filepath.Join(m.root, "data", name))
		}
	}
}
