package coremgr

import (
	"errors"
	"maps"
	"net"
	"os"
	"path/filepath"
	"time"
)

func (m *Manager) Action(action string, x Instance) (string, error) {
	return m.ConfirmedAction(action, x, false)
}

// ConfirmedAction checks the stored instance under the same lock as the change.
// A name-only request must never bypass confirmation by omitting the Tor kind.
func (m *Manager) ConfirmedAction(action string, x Instance, confirmed bool) (string, error) {
	return m.confirmedAction(action, x, confirmed, false, false)
}
func (m *Manager) confirmedAction(action string, x Instance, confirmed, linked, planSave bool) (string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
		return "", errors.New("manager closed")
	}
	old, exists := m.instances[x.Name]
	if old.Kind == VPN && (action == "delete" && old.Options["planSession"] != "" || m.syncing[x.Name] != nil && (action == "edit" || action == "delete" || action == "revokeVPN")) {
		return "", errPlanBusy
	}
	rotate := action == "edit" && old.Kind == VPN && x.Options["extra"] != ""
	if old.Kind == SingBox || x.Kind == SingBox || action == "create" && singName(x.Name) {
		return "", errors.New("manage sing-box through Inbounds")
	}
	if (action == "start" || action == "restart" || action == "apply") && m.paused(old.Kind) {
		return "", errors.New("core is in maintenance")
	}
	if accountServer(old.Kind) || accountServer(x.Kind) || action == "create" && (reservedServerName(x.Name) || matchesServer(Instance{Name: x.Name, Kind: MieruServer})) {
		return "", errors.New("manage account servers through Inbounds")
	}
	i := old
	hasLinks := false
	if old.Kind == VPN {
		for _, dep := range m.instances {
			if dep.Kind == VPN && dep.Options["credentialSource"] == old.Name {
				hasLinks = true
				break
			}
		}
		if action == "delete" && hasLinks {
			return "", errors.New("remove the linked profiles first")
		}
		if action == "revokeVPN" {
			if !confirmed || old.Options["accountID"] == "" || old.Options["credentialSource"] != "" || !shareable(old) {
				return "", errLink
			}
			return "", m.updateGroup(old, true)
		}
		if old.Options["revoked"] != "" && action != "edit" && action != "stop" && action != "delete" {
			return "", errLink
		}
	}
	if !exists && action != "create" {
		return "", errors.New("unknown instance")
	}
	if old.Kind == "tor" || x.Kind == "tor" {
		switch action {
		case "create", "edit", "start", "restart":
			if !confirmed {
				return "", errors.New("Tor confirmation required")
			}
			if action == "start" || action == "restart" {
				if x.Port != old.Port || x.Options["exitCountry"] != old.Options["exitCountry"] {
					return "", errors.New("Tor settings changed; preview again")
				}
			} else if err := checkTorCountry(x.Options["exitCountry"]); err != nil {
				return "", err
			}
		}
	}
	if old.Kind == "gost" && action != "edit" && action != "create" {
		if err := m.gostTunnelDependencies(old, action); err != nil {
			return "", err
		}
	}
	c := m.jobs[x.Name]
	if action == "restart" && x.Options["disconnectUser"] != "" && (!confirmed || !gostDisconnectAllowed(old, c, x.Options)) {
		return "", errors.New("GOST identity changed or unavailable")
	}
	switch action {
	case "create", "edit":
		if action == "create" && exists {
			return "", errors.New("name taken")
		}
		if exists && (old.Kind != x.Kind || old.Port != x.Port || old.Version != x.Version) {
			return "", errors.New("kind, port and version cannot be edited here")
		}
		if !exists && x.Port == 0 {
			if !m.IsProxy(x) {
				return "", errors.New("explicit server port required")
			}
			l, e := net.Listen("tcp", "127.0.0.1:0")
			if e != nil {
				return "", e
			}
			x.Port = l.Addr().(*net.TCPAddr).Port
			l.Close()
		}
		// A caller retaining the request must not mutate validated settings
		// or learn a stored key when a blank field preserves the old value.
		x.Options = maps.Clone(x.Options)
		if x.Options == nil {
			x.Options = map[string]string{}
		}
		if dnsServer(x.Kind) || dnsClient(x.Kind) {
			for _, key := range []string{"listen", "peer", "dnsttCompat"} {
				if _, ok := x.Options[key]; !ok && old.Options[key] != "" {
					x.Options[key] = old.Options[key]
				}
			}
			if dnsServer(x.Kind) && !net.ParseIP(dnsHost(x.Options["listen"])).IsLoopback() && !confirmed {
				return "", errors.New("confirm remote DNS access and authentication on the destination service")
			}
		}
		// Preserve optional settings when editing from an older client.
		if old.Kind == "paqet" {
			for _, key := range []string{"forward", "rcvwnd", "sndwnd"} {
				if _, ok := x.Options[key]; !ok && old.Options[key] != "" {
					x.Options[key] = old.Options[key]
				}
			}
		}
		if x.Kind == VPN {
			if err := applyPlanFields(old, &x, planSave); err != nil {
				return "", err
			}
		}
		if x.Kind == VPN || x.Kind == "firefox" {
			if !confirmed {
				return "", errors.New("confirm VPN profile")
			}
			if exists && (old.Options["provider"] != x.Options["provider"] || old.Options["method"] != x.Options["method"] || old.Options["account"] != x.Options["account"]) {
				return "", errors.New("create a separate profile to change provider, account or method")
			}
			if x.Kind == VPN {
				if err := m.linkOptions(x, old, linked); err != nil {
					return "", err
				}
				if hasLinks && x.Options["profile"] != "" {
					return "", errors.New("remove linked profiles before replacing the source profile")
				}
			}
			if x.Options["profile"] != "" && old.Options["extra"] != "" && x.Options["extra"] == "" {
				return "", errors.New("re-enter credentials when replacing a profile")
			}
		}
		if x.Kind == "gost" {
			if !confirmed {
				return "", errors.New("confirm GOST service settings")
			}
			expected := x.Options["_impact"]
			delete(x.Options, "_impact")
			if err := retainGostPassword(x, old); err != nil {
				return "", err
			}
			if expected != "" {
				running := old
				if c == nil || !c.alive() {
					running = Instance{}
				}
				if expected != m.gostImpact(running, x) {
					return "", errors.New("GOST service state changed, preview again")
				}
			}
		} else {
			for _, f := range drivers[x.Kind].Fields {
				if f.Secret && x.Options[f.Key] == "" {
					x.Options[f.Key] = old.Options[f.Key]
				}
			}
		}
		if old.RulesApplied {
			return "", errors.New("remove managed network rules before editing")
		}
		x.RulesApplied = old.RulesApplied
		x.Previous = old.Previous
		x.Enabled = old.Enabled
		if x.Kind == "gost" {
			if err := m.gostTunnelDependencies(x, action); err != nil {
				return "", err
			}
		}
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
		if i.RulesApplied {
			return "", errors.New("remove managed network rules before deletion")
		}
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
		// Record intent before touching the host so interrupted applies remain removable.
		if action != "preview" {
			if x.Kind != i.Kind || x.Port != i.Port {
				return "", errors.New("refresh the firewall preview")
			}
			for _, f := range d.Fields {
				if !f.Secret && x.Options[f.Key] != i.Options[f.Key] {
					return "", errors.New("settings changed; preview the rules again")
				}
			}
		}
		if action == "apply" && !i.RulesApplied {
			i.RulesApplied = true
			if e := m.persist(i, false); e != nil {
				return "", e
			}
			m.instances[i.Name] = i
		}
		result, e := d.Network(i, action)
		if action == "apply" && e != nil && !old.RulesApplied {
			// An unsuccessful nft transaction did not change the rules. A failed
			// opt-in check must not prevent later edits or deletion.
			if err := m.persist(old, false); err != nil {
				return "", errors.Join(e, err)
			}
			m.instances[i.Name] = old
		}
		if e == nil && action == "removeRules" {
			i.RulesApplied = false
			if e = m.persist(i, false); e != nil {
				return "", e
			}
			m.instances[i.Name] = i
		}
		if e == nil {
			c.event(action)
		}
		return result, e
	default:
		return "", errors.New("unknown operation")
	}
	if action != "stop" {
		if e := m.validate(i); e != nil {
			return "", e
		}
		if (i.Kind == "paqet" || i.Kind == "gost") && (action == "create" || action == "edit") {
			var running Instance
			if c != nil && c.alive() {
				running = old
			}
			check := checkPaqetBinds
			if i.Kind == "gost" {
				check = checkGostBinds
			}
			if err := check(i, running); err != nil {
				return "", err
			}
		}
		r, _ := find(i.Kind, i.Version)
		if e := verify(m.bin(i.Kind, i.Version), r); e != nil {
			return "", errors.New("install verified version first")
		}
	}
	if i.Kind == VPN && (action == "edit" || action == "create" || action == "switch" || action == "rollback") {
		raw, _, err := providerConfig(i, false)
		if err != nil {
			return "", err
		}
		if err = m.checkSingBinary(m.bin(i.Kind, i.Version), raw); err != nil {
			return "", err
		}
	}
	if rotate && (hasLinks || old.Options["revoked"] != "") && old.Options["credentialSource"] == "" {
		return "", m.updateGroup(i, false)
	}
	if action == "edit" && old.Kind == "gost" && c != nil && c.alive() && m.gostLiveEligible(old, i) {
		return "", m.applyGostLive(old, i, c)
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
	if i.Enabled && !m.paused(i.Kind) {
		e := m.start(i, c)
		// A child rejecting a config usually exits immediately. Preserve the old working
		// assignment for a failed hot change, not just a failed exec.
		if e == nil && old.Enabled && (action == "edit" || action == "switch" || action == "rollback") {
			select {
			case <-c.done:
				e = errors.New("new process exited during startup")
				c.cmd = nil
			case <-time.After(750 * time.Millisecond):
			}
		}
		if e != nil {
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
