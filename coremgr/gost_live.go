package coremgr

import (
	"encoding/json"
	"errors"
	"path/filepath"
)

// GOST reloads named hop files, not inline service forwarders. Keep this
// opt-in because each poll rebuilds the nodes and their failure markers.
func validateGostLive(i Instance) error {
	switch i.Options["liveTargets"] {
	case "", "off":
		return nil
	case "on":
		switch i.Options["mode"] {
		case "tcp", "udp", "rtcp", "rudp", "reverse":
			return nil
		}
	}
	return errors.New("live targets require TCP, UDP, remote forwarding or HTTP reverse")
}

func prepareGostLive(i Instance, dir string, cfg map[string]any) error {
	if i.Options["liveTargets"] != "on" {
		return nil
	}
	svc := cfg["services"].([]any)[0].(map[string]any)
	forward := svc["forwarder"].(map[string]any)
	nodes, err := json.Marshal(forward["nodes"])
	if err != nil {
		return err
	}
	path, err := dnsPrivateFile(dir, "gost-targets.json", nodes)
	if err != nil {
		return err
	}
	cfg["hops"] = []any{map[string]any{
		"name": "targets", "selector": forward["selector"], "reload": "1s",
		"file": map[string]string{"path": path},
	}}
	svc["forwarder"] = map[string]string{"hop": "targets"}
	return nil
}

// Called under m.mu after validation. An explicit allow-list of mutable
// fields keeps changes to access rules, credentials and limits on restart.
func (m *Manager) gostLiveEligible(old, i Instance) bool {
	if old.Kind != "gost" || old.Name != i.Name || old.Version != i.Version || old.Port != i.Port ||
		m.paused("gost") || old.Options["liveTargets"] != "on" || validateGostLive(old) != nil {
		return false
	}
	for _, f := range gostFields {
		if f.Key != "targets" && old.Options[f.Key] != i.Options[f.Key] {
			return false
		}
	}
	return true
}

func (m *Manager) gostImpact(old, i Instance) string {
	if old.Kind == "" {
		if saved := m.instances[i.Name]; saved.Enabled && !m.paused("gost") {
			return "start with new settings"
		}
		return "save only (stopped)"
	}
	if m.gostLiveEligible(old, i) {
		return "live · existing streams stay open, new flows after next 1s poll · reachability unverified"
	}
	return "restart · existing connections will close"
}

func (m *Manager) applyGostLive(old, i Instance, c *child) error {
	cfg, err := gostConfig(i, false)
	if err != nil {
		return err
	}
	if err = m.persist(i, false); err != nil {
		return err
	}
	// Publish only after the state write succeeds. dnsPrivateFile atomically
	// replaces the 0600 node list. Failed replacements leave the old list intact.
	if err = prepareGostLive(i, filepath.Join(m.root, "data", i.Name), cfg); err != nil {
		if restore := m.persist(old, false); restore != nil {
			c.event("GOST live target state restore failed")
			return errors.New("GOST live targets unchanged but stored settings could not be restored")
		}
		c.event("GOST live target edit rolled back")
		return errors.New("GOST live targets unchanged, previous settings restored")
	}
	m.instances[i.Name] = i
	c.event("GOST targets published for next reload")
	return nil
}
