package coremgr

import (
	"context"
	"maps"
	"net"
	"net/http"
	"time"
)

// Catalog downloads use the same public-only transport as manual provisioning.
func (m *Manager) SetProviderCatalogClient(c *http.Client) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.catalogClient = c
}
func dynamicSupported(i Instance) bool {
	if i.Kind != VPN || i.Options["revoked"] != "" {
		return false
	}
	if i.Options["plan"] != "" {
		return planMethod(i)
	}
	switch i.Options["method"] {
	case "openvpn":
		if i.Options["provider"] == "vpngate" {
			return false // the running core already changes its relay itself
		}
		return dynamicOpenVPNSupported(i) || len(openVPNRemotes(i)) > 1
	case "socks5":
		return nordSOCKSSupported(i)
	case "v2ray":
		return subscriptionSupported(i)
	}
	return dynamicWGSupported(i) || protonDynamicSupported(i) || surfDynamicSupported(i) || tgDynamicSupported(i)
}
func buildExit(ctx context.Context, c *http.Client, i Instance, skip map[string]bool) (Instance, string, error) {
	switch {
	case i.Options["plan"] != "":
		return wgPlanExit(i, skip)
	case subscriptionSupported(i):
		return subscriptionExit(ctx, i, skip)
	case nordSOCKSSupported(i):
		return nordSOCKS(ctx, c, i, skip)
	case tgDynamicSupported(i):
		return tgDynamic(ctx, c, i, skip)
	case protonDynamicSupported(i):
		return protonDynamic(ctx, c, i, skip)
	case surfDynamicSupported(i):
		return surfDynamic(ctx, c, i, skip)
	}
	if dynamicOpenVPNSupported(i) {
		return dynamicOpenVPN(ctx, c, i, skip)
	}
	if i.Options["method"] == "openvpn" {
		return fileOpenVPN(i, skip)
	}
	return dynamicWG(ctx, c, i, skip)
}
func probeExit(ctx context.Context, target string, anti bool) bool {
	if anti {
		return checkAccess(ctx, target)
	}
	return measureConnection(ctx, target).Healthy
}

// One temporary process per source and mode, shared by inbound listeners.
// No credential or generated profile is persisted. Manager.mu protects all fields.
type dynamicExit struct {
	process            *child
	target, host, peer string
	until              time.Time
	pending            chan struct{}
}

func (d *dynamicExit) stop() {
	if d.process != nil {
		d.process.stop()
	}
	d.process = nil
	d.target, d.host, d.peer = "", "", ""
}
func (c *child) stopExits() {
	for _, d := range c.exits {
		d.stop()
	}
	c.exits = nil
}

func (m *Manager) dynamicInUse(i Instance, anti bool) bool {
	for v, r := range m.vpnRoutes {
		if v.Dynamic && v.Anti403 == anti && v.usable(i) && r.traffic.streams.Load() > 0 {
			return true
		}
	}
	return false
}

func (m *Manager) dynamicTarget(ctx context.Context, v vpnChoice, r *vpnRelay,
	build func(context.Context, *http.Client, Instance, map[string]bool) (Instance, string, error),
	check func(context.Context, string, bool) bool) string {
	ctx, cancel := context.WithTimeout(ctx, 25*time.Second)
	defer cancel()
	for ctx.Err() == nil {
		m.mu.Lock()
		if m.catalogClient == nil || m.vpnTargetLocked(v, r) == "" {
			m.mu.Unlock()
			return ""
		}
		base := m.instances[r.active]
		src := m.jobs[r.active]
		if !base.Enabled || !dynamicSupported(base) || m.paused(VPN) {
			m.mu.Unlock()
			return ""
		}
		if src.exits == nil {
			src.exits = make(map[bool]*dynamicExit)
		}
		d := src.exits[v.Anti403]
		if d == nil {
			d = &dynamicExit{}
			src.exits[v.Anti403] = d
		}
		if wait := d.pending; wait != nil {
			m.mu.Unlock()
			select {
			case <-ctx.Done():
				return ""
			case <-wait:
				continue
			}
		}
		if d.process != nil && !d.process.alive() {
			d.stop()
			d.until = time.Time{}
		}
		if time.Now().Before(d.until) {
			target := d.target
			m.mu.Unlock()
			return target
		}
		wait := make(chan struct{})
		d.pending = wait
		client := m.catalogClient
		if useSyncedCatalog(base) && publicSync(base) {
			ctx = context.WithValue(ctx, catalogContext{}, catalogData{read: m.catalogs})
		}

		valid := func() bool {
			return !m.closed && src.exits[v.Anti403] == d && m.jobs[base.Name] == src && src.alive() && src.ready && m.instances[base.Name].Enabled && v.usable(m.instances[base.Name])
		}
		// Never hold the manager lock across a remote catalog or tunnel request.
		skip := map[string]bool{}
		for attempts := 0; attempts < 3 && valid() && ctx.Err() == nil; attempts++ {
			if d.target == "" {
				request := base
				request.Options = maps.Clone(base.Options)
				m.mu.Unlock()
				i, host, err := build(ctx, client, request, skip)
				m.mu.Lock()
				if !valid() || ctx.Err() != nil || host == "" || skip[host] {
					break
				}
				skip[host] = true
				if err != nil {
					continue
				}
				peer, _ := dynamicWGPeer(i)
				current, _ := dynamicWGPeer(base)
				if peer != "" && peer == current {
					// Two sockets with the same device key on one peer would roam.
					d.target = addr(base)
				} else {
					if other := src.exits[!v.Anti403]; peer != "" && other != nil && other.peer == peer {
						continue
					}
					l, e := net.Listen("tcp4", "127.0.0.1:0")
					if e != nil {
						break
					}
					i.Port = l.Addr().(*net.TCPAddr).Port
					l.Close()
					proc := &child{}
					if m.start(i, proc) != nil {
						proc.stop()
						continue
					}
					d.process = proc
					d.target = addr(i)
				}
				d.host, d.peer = host, peer
			}
			skip[d.host] = true
			target := d.target
			m.mu.Unlock()
			trial, stop := context.WithTimeout(ctx, 8*time.Second)
			ok := check(trial, target, v.Anti403)
			stop()
			m.mu.Lock()
			if !valid() {
				break
			}
			if ok && (d.process == nil || d.process.alive()) {
				d.until = time.Now().Add(10 * time.Minute)
				src.event("VPN catalog selected " + d.host)
				break
			}
			d.stop()
		}
		d.pending = nil
		close(wait)
		if !valid() || d.target == "" || !time.Now().Before(d.until) {
			d.stop()
			d.until = time.Now().Add(time.Minute)
			if valid() {
				src.event("VPN catalog unavailable or no tested server passed; retry in 60s")
			}
			m.mu.Unlock()
			return ""
		}
		target := d.target
		m.mu.Unlock()
		return target
	}
	return ""
}
