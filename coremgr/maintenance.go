package coremgr

import (
	"errors"
	"maps"
)

// Calling code holds m.mu.
func (m *Manager) paused(kind string) bool { return m.maintenance["all"] || m.maintenance[kind] }

func (m *Manager) Maintenance(kind string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.paused(kind)
}

// Keep the requested enabled flags. A global pause must never erase a per-core pause.
func (m *Manager) SetMaintenance(kind string, on bool) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
		return errors.New("core manager closed")
	}
	if _, ok := drivers[kind]; !ok && kind != "all" && kind != "xray" && kind != "tuic" && kind != "connection" {
		return errors.New("unknown maintenance target")
	}
	if m.maintenance[kind] == on {
		return nil
	}
	next := maps.Clone(m.maintenance)
	if on {
		next[kind] = true
	} else {
		delete(next, kind)
	}
	if err := m.writeState("maintenance.json", next); err != nil {
		return err
	}
	wasPaused := m.paused("connection")
	m.maintenance = next
	for name, i := range m.instances {
		if m.paused(i.Kind) {
			c := m.jobs[name]
			if c.alive() {
				c.event("paused for maintenance")
			}
			c.stop()
		}
	}
	if c := m.connections; c != nil && wasPaused != m.paused("connection") {
		_, err := c.applyLocked(c.state.Config, false)
		if err != nil {
			c.state.Error = err.Error()
			return err
		}
	}
	return nil
}
