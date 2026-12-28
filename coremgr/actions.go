package coremgr

import (
	"errors"
	"net"
	"os"
	"path/filepath"
)

func (m *Manager) Action(action string, x Instance) (string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
		return "", errors.New("manager closed")
	}
	old, exists := m.instances[x.Name]
	i := old
	if !exists && action != "create" {
		return "", errors.New("unknown instance")
	}
	c := m.jobs[x.Name]
	switch action {
	case "create", "edit":
		if action == "create" && exists {
			return "", errors.New("name taken")
		}
		if exists && (old.Kind != x.Kind || old.Port != x.Port || old.Version != x.Version) {
			return "", errors.New("kind, port and version cannot be edited here")
		}
		if !exists && x.Port == 0 {
			l, e := net.Listen("tcp", "127.0.0.1:0")
			if e != nil {
				return "", e
			}
			x.Port = l.Addr().(*net.TCPAddr).Port
			l.Close()
		}
		if x.Options == nil {
			x.Options = map[string]string{}
		}
		for _, f := range drivers[x.Kind].Fields {
			if f.Secret && x.Options[f.Key] == "" {
				x.Options[f.Key] = old.Options[f.Key]
			}
		}
		x.Previous = old.Previous
		x.Enabled = old.Enabled
		i = x
	case "start", "restart":
		i.Enabled = true
	case "stop":
		i.Enabled = false
	case "switch", "rollback":
		v := x.Version
		if action == "rollback" {
			v = i.Previous
		}
		if v == "" || v == i.Version {
			return "", errors.New("choose another installed version")
		}
		i.Previous, i.Version = i.Version, v
	case "delete":
		if i.Enabled {
			return "", errors.New("stop instance before deletion")
		}
		if e := m.persist(i, true); e != nil {
			return "", e
		}
		c.stop()
		delete(m.jobs, i.Name)
		delete(m.instances, i.Name)
		return "", os.RemoveAll(filepath.Join(m.root, "data", i.Name))
	case "preview", "apply", "removeRules":
		d := drivers[i.Kind]
		if d.Network == nil {
			return "", errors.New("no network rules")
		}
		return d.Network(i, action)
	default:
		return "", errors.New("unknown operation")
	}
	if action != "stop" {
		if e := m.validate(i); e != nil {
			return "", e
		}
		r, _ := find(i.Kind, i.Version)
		if e := verify(m.bin(i.Kind, i.Version), r); e != nil {
			return "", errors.New("install verified version first")
		}
	}
	if e := m.persist(i, false); e != nil {
		return "", e
	}
	if c == nil {
		c = &child{}
		m.jobs[i.Name] = c
	} else {
		c.stop()
	}
	m.instances[i.Name] = i
	c.event(action + " " + i.Version)
	if i.Enabled {
		if e := m.start(i, c); e != nil {
			c.failed("start failed: " + e.Error())
			if exists && old.Enabled && (action == "edit" || action == "switch" || action == "rollback") {
				if err := m.persist(old, false); err != nil {
					return "", err
				}
				m.instances[i.Name] = old
				c.event("restored previous settings")
				if err := m.start(old, c); err != nil {
					c.failed("restore failed")
					return "", errors.Join(e, err)
				}
			}
			return "", e
		}
	}
	return "", nil
}
