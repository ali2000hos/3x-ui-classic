package coremgr

import (
	"crypto/rand"
	"errors"
	"maps"
	"slices"
)

var errLink = errors.New("select an active OpenVPN account from the same provider")

func shareable(i Instance) bool {
	p, m := ProviderOf(i)
	if i.Kind != VPN || m != "openvpn" || !slices.Contains([]string{"proton", "nord", "surfshark", "windscribe", "torguard"}, p) {
		return false
	}
	_, err := providerCredentials(i.Options["extra"])
	return err == nil
}
func validateCredentialLinks(all map[string]Instance) error {
	ids := map[string]bool{}
	for _, i := range all {
		if i.Kind != VPN {
			continue
		}
		id := i.Options["accountID"]
		if i.Options["credentialSource"] == "" && id != "" {
			if ids[id] || !shareable(i) && !(planMethod(i) && i.Options["plan"] != "") {
				return errLink
			}
			ids[id] = true
		}
		if i.Options["revoked"] != "" && i.Enabled {
			return errLink
		}
		if src := i.Options["credentialSource"]; src != "" {
			root := all[src]
			if id == "" || root.Options["credentialSource"] != "" || !shareable(root) || !shareable(i) || src == i.Name {
				return errLink
			}
			account := root.Options["account"]
			if account == "" {
				account = src
			}
			if i.Options["account"] != account {
				return errLink
			}
			for _, k := range []string{"accountID", "provider", "extra", "revoked"} {
				if i.Options[k] != root.Options[k] {
					return errLink
				}
			}
		}
	}
	return nil
}

// Construct a linked profile only through the provider's verified relay builder.
// Never attach stored credentials to an uploaded profile or return them to the browser.
func (m *Manager) CreateLinked(i Instance, source string, build func(Instance) (Instance, error)) error {
	m.mu.Lock()
	root := m.instances[source]
	m.mu.Unlock()
	if root.Options["accountID"] == "" || !shareable(root) || root.Options["credentialSource"] != "" || root.Options["revoked"] != "" || i.Kind != VPN || i.Options["method"] != "openvpn" || i.Options["provider"] != root.Options["provider"] || i.Options["extra"] != "" || i.Options["profile"] != "" {
		return errLink
	}
	i.Options = maps.Clone(i.Options)
	i.Options["extra"] = root.Options["extra"]
	i.Options["account"] = root.Options["account"]
	if i.Options["account"] == "" {
		i.Options["account"] = source
	}
	x, err := build(i)
	if err != nil {
		return err
	}
	x.Options["credentialSource"] = source
	x.Options["accountID"] = root.Options["accountID"]
	_, err = m.confirmedAction("create", x, true, true, false)
	return err
}

func (m *Manager) linkOptions(x, old Instance, linked bool) error {
	o := x.Options
	if old.Kind == VPN {
		if old.Options["credentialSource"] != "" && (o["extra"] != "" || o["profile"] != "") {
			return errors.New("replace credentials on the source account only")
		}
		for _, k := range []string{"credentialSource", "accountID", "revoked"} {
			o[k] = old.Options[k]
		}
		return nil
	}
	for _, v := range m.instances {
		if id := v.Options["accountID"]; id != "" && (id == o["account"] || id == x.Name) {
			return errLink
		}
	}
	if linked {
		root := m.instances[o["credentialSource"]]
		if root.Options["accountID"] == "" || root.Options["accountID"] != o["accountID"] || root.Options["extra"] != o["extra"] || root.Options["revoked"] != "" {
			return errLink
		}
	} else {
		if o["credentialSource"] != "" || o["accountID"] != "" || o["revoked"] != "" {
			return errLink
		}
		if shareable(x) || planMethod(x) && o["plan"] != "" {
			o["accountID"] = rand.Text()
		}
	}
	return nil
}

// Persist a linked group in the same encrypted instance snapshot. No running
// process may continue using a superseded credential after a rotation.
func (m *Manager) updateGroup(i Instance, revoke bool) error {
	before := m.instances
	next := maps.Clone(before)
	for n, x := range before {
		if n != i.Name && (x.Kind != VPN || x.Options["credentialSource"] != i.Name) {
			continue
		}
		if !revoke && x.Enabled {
			return errors.New("stop linked profiles before rotating credentials")
		}
		if n == i.Name {
			x = i
		}
		x.Options = maps.Clone(x.Options)
		if revoke {
			x.Enabled = false
			x.Options["revoked"] = "yes"
		} else {
			x.Options["extra"] = i.Options["extra"]
			delete(x.Options, "revoked")
		}
		next[n] = x
	}
	if err := validateCredentialLinks(next); err != nil {
		return err
	}
	m.instances = next
	if err := m.persist(next[i.Name], false); err != nil {
		m.instances = before
		return err
	}
	if revoke {
		for n, x := range next {
			if n == i.Name || x.Kind == VPN && x.Options["credentialSource"] == i.Name {
				m.jobs[n].stop()
			}
		}
	}
	return nil
}
