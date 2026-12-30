package coremgr

import (
	"errors"
	"fmt"
	"net"
	"strings"

	"github.com/google/uuid"
)

func gostTunnelClient(mode string) bool { return mode == "tunnel-bind" || mode == "tunnel-connect" }

func checkGostTunnel(o map[string]string) error {
	if !gostTunnelClient(o["mode"]) {
		if o["tunnelID"] != "" {
			return errors.New("tunnel ID requires tunnel-bind or tunnel-connect")
		}
		return nil
	}
	id, err := uuid.Parse(o["tunnelID"])
	if err != nil || id == uuid.Nil || id.String() != o["tunnelID"] {
		return errors.New("enter a canonical nonzero lowercase UUID for the GOST tunnel ID")
	}
	host, _, _ := net.SplitHostPort(o["peer"])
	if net.ParseIP(host).IsLoopback() && host != "127.0.0.1" {
		return errors.New("local GOST tunnel requires a managed 127.0.0.1 peer")
	}
	return nil
}

// Each managed relay shares one credential with its bind and connect clients. GOST
// routes authenticated requests by UUID, which is not itself a credential.
func (m *Manager) gostTunnelDependencies(i Instance, action string) error {
	old := m.instances[i.Name]
	mode, peer, id := i.Options["mode"], i.Options["peer"], i.Options["tunnelID"]
	if !strings.HasPrefix(mode, "tunnel-") && !strings.HasPrefix(old.Options["mode"], "tunnel-") {
		return nil
	}
	host, _, _ := net.SplitHostPort(peer)
	local := host == "127.0.0.1" && gostTunnelClient(mode)
	needsRelay := local
	needsBind := local && mode == "tunnel-connect"
	starting := action == "start" || action == "restart" || i.Enabled && action != "stop" && action != "delete"
	for name, other := range m.instances {
		if name == i.Name || other.Kind != "gost" {
			continue
		}
		om := other.Options["mode"]
		depends := old.Options["mode"] == "tunnel-server" && gostTunnelClient(om) && other.Options["peer"] == addr(old) ||
			old.Options["mode"] == "tunnel-bind" && om == "tunnel-connect" && other.Options["peer"] == old.Options["peer"] && other.Options["tunnelID"] == old.Options["tunnelID"]
		if depends {
			if action == "delete" || action == "edit" && (mode != old.Options["mode"] || peer != old.Options["peer"] || id != old.Options["tunnelID"] || i.Options["username"] != old.Options["username"] || i.Options["password"] != old.Options["password"]) {
				return fmt.Errorf("remove dependent GOST instance %s first", name)
			}
			if other.Enabled && action != "watchdog" && (action != "start" || m.jobs[i.Name] != nil && m.jobs[i.Name].alive()) {
				return fmt.Errorf("stop dependent GOST instance %s first", name)
			}
		}
		if action == "stop" || action == "delete" {
			continue
		}
		matchingBind := om == "tunnel-bind" && peer == other.Options["peer"] && id == other.Options["tunnelID"]
		if matchingBind && mode == "tunnel-bind" {
			return errors.New("duplicate managed GOST tunnel binding")
		}
		if local && om == "tunnel-server" && peer == addr(other) {
			if i.Options["username"] != other.Options["username"] || i.Options["password"] != other.Options["password"] {
				return errors.New("managed GOST peer credentials do not match")
			}
			needsRelay = false
		} else if needsBind && matchingBind {
			needsBind = false
		} else {
			continue
		}
		if starting && (!other.Enabled || m.jobs[name] == nil || !m.jobs[name].alive()) {
			return fmt.Errorf("start GOST dependency %s first", name)
		}
	}
	if action == "delete" || action == "stop" {
		return nil
	}
	if needsRelay {
		return errors.New("local GOST tunnel requires a managed tunnel-server at the peer address")
	}
	if needsBind {
		return errors.New("create a managed tunnel-bind with this tunnel ID first")
	}
	return nil
}

// The manager may restore processes in any order. Wait for the configured
// dependencies without consuming the retry allowance of the client.
func (m *Manager) gostTunnelBlocked(i Instance) bool {
	if !i.Enabled || !gostTunnelClient(i.Options["mode"]) || m.gostTunnelDependencies(i, "watchdog") == nil {
		return false
	}
	c := m.jobs[i.Name]
	if c != nil && c.alive() {
		c.stop()
		c.event("waiting for GOST tunnel dependency")
	}
	return true
}
