package coremgr

import (
	"context"
	"errors"
	"net"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

type vpnChoice struct {
	Provider, Method, Account, Country, City, Server string
	Failover, Anti403, Dynamic                       bool
	accountID                                        string // resolved once from the selection, never accepted from JSON
}
type vpnRelay struct {
	net.Listener
	cancel  context.CancelFunc
	wg      sync.WaitGroup
	traffic relayTraffic
	active  string
	asked   time.Time // when a configuration was last built with it
}

// Only IP tunnels with a verified SOCKS UDP path are eligible. Web proxies,
// application gateways and unknown extensions remain TCP-only.
func ProviderUDP(provider, method string) bool {
	switch method {
	case "wireguard", "lwo", "quic", "shadowsocks", "udp2tcp", "wg-tcp", "openvpn", "openconnect", "stealth", "wstunnel":
		for _, p := range Providers() {
			if p.ID == provider && p.Kind == VPN {
				return slices.Contains(p.Methods, method)
			}
		}
	}
	return false
}

func VPNRouteUDP(raw string) bool {
	var v vpnChoice
	return len(raw) <= 2048 && providerJSON(raw, &v) && ProviderUDP(v.Provider, v.Method)
}

func (v vpnChoice) matches(i Instance) bool {
	id, method := ProviderOf(i)
	account := i.Options["account"]
	if account == "" {
		account = i.Name
	}
	if i.Options["plan"] != "" && v.Account != i.Options["accountID"] {
		return false
	}
	return id != "" && id == v.Provider && method == v.Method && method != "" && v.Account != "" && (account == v.Account || i.Options["accountID"] == v.Account) &&
		(v.Country == "" || v.Country == i.Options["country"]) &&
		(v.City == "" || v.City == i.Options["city"])
}

var errVPNChoice = errors.New("select an existing matching VPN account, protocol and server")

func (m *Manager) vpnChoiceLocked(raw string) (vpnChoice, error) {
	var v vpnChoice
	if m.closed || len(raw) > 2048 || !providerJSON(raw, &v) {
		return v, errVPNChoice
	}
	if v.Dynamic && (v.Country != "" || v.City != "" || v.Server != "") {
		return v, errVPNChoice
	}
	if v.Anti403 && (v.Country != "" || v.City != "" || v.Server != "" || !v.Failover) {
		return v, errVPNChoice
	}
	// A legacy label may identify a pinned server, but ambiguous Auto
	// selections cannot silently switch between independent credentials.
	found := false
	capable := false
	for _, i := range m.instances {
		if !v.matches(i) || v.Server != "" && v.Server != i.Name {
			continue
		}
		if found && i.Options["accountID"] != v.accountID {
			return v, errors.New("multiple VPN accounts have this label; select a specific account")
		}
		v.accountID = i.Options["accountID"]
		found = true
		if v.Dynamic && dynamicSupported(i) {
			capable = true
		}
	}
	if !found || v.Dynamic && !capable {
		return v, errVPNChoice
	}
	return v, nil
}

func (m *Manager) ValidateVPNRoute(raw string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	_, err := m.vpnChoiceLocked(raw)
	return err
}

func (v vpnChoice) usable(i Instance) bool {
	return v.matches(i) && v.accountID == i.Options["accountID"] && i.Options["revoked"] == ""
}

// Resolve again for every new stream. No system proxy, host routing or direct fallback.
// Active streams stay pinned. Only use measured quality for this process generation.
func (m *Manager) vpnTargetLocked(v vpnChoice, r *vpnRelay) string {
	if m.closed {
		return ""
	}
	best, rank := "", -1
	for name, i := range m.instances {
		if !v.usable(i) || v.Dynamic && !dynamicSupported(i) {
			continue
		}
		j := m.jobs[name]
		if j == nil || !j.ready || !j.alive() {
			continue
		}
		score := 0
		if c := m.connections; c != nil && c.state.Config.Monitor {
			for _, s := range c.state.Stats {
				if s.Name == name && s.generation == j.done {
					if !s.Healthy && s.streak(false, 2) {
						score = -1
					} else if s.Healthy {
						score = 1 + s.Score
					}
				}
			}
		}
		if v.Dynamic {
			score = max(0, score)
		}
		if score < 0 || !v.Dynamic && v.Anti403 && j.access.denied() {
			continue
		}
		if name == v.Server {
			score += 1000
		}
		if name == r.active {
			score += 5
		}
		if score > rank || score == rank && name < best {
			best, rank = name, score
		}
	}
	if !v.Failover {
		pinned := v.Server
		if pinned == "" {
			pinned = r.active
		}
		if pinned != "" {
			i := m.instances[pinned]
			j := m.jobs[pinned]
			if !v.usable(i) || j == nil || !j.ready || !j.alive() {
				return ""
			}
			return addr(i)
		}
	}
	if best == "" {
		return ""
	}
	r.active = best
	return addr(m.instances[best])
}

func (m *Manager) VPNRoute(raw string) (int, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	v, err := m.vpnChoiceLocked(raw)
	if err != nil {
		return 0, true, err
	}
	if m.vpnRoutes == nil {
		m.vpnRoutes = make(map[vpnChoice]*vpnRelay)
	}
	r := m.vpnRoutes[v]
	if r == nil {
		if len(m.vpnRoutes) >= 512 {
			return 0, true, errors.New("VPN relay capacity reached")
		}
		l, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			return 0, true, err
		}
		ctx, cancel := context.WithCancel(context.Background())
		r = &vpnRelay{Listener: l, cancel: cancel}
		r.traffic.udp = ProviderUDP(v.Provider, v.Method)
		m.vpnRoutes[v] = r
		r.wg.Go(func() {
			acceptSOCKS(ctx, l, &r.wg, &r.traffic, func() string {
				if v.Dynamic {
					return m.dynamicTarget(ctx, v, r, buildExit, probeExit)
				}
				if v.Anti403 {
					return m.checkedTarget(ctx, v, r, checkAccess)
				}
				m.mu.Lock()
				defer m.mu.Unlock()
				return m.vpnTargetLocked(v, r)
			})
		})
	}
	r.asked = time.Now()
	return r.Addr().(*net.TCPAddr).Port, !r.traffic.udp, nil
}

// RetireVPNRoutes closes the relays no configuration refers to any more: neither
// config, what the core beside this manager runs with, nor a sing-box instance. A
// new configuration has a minute to reach its process.
func (m *Manager) RetireVPNRoutes(config string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for v, r := range m.vpnRoutes {
		if time.Since(r.asked) < time.Minute {
			continue
		}
		port := strconv.Itoa(r.Addr().(*net.TCPAddr).Port)
		used := strings.Contains(config, port)
		for _, i := range m.instances {
			used = used || i.Kind == SingBox && strings.Contains(i.Options["config"], port)
		}
		if !used {
			r.cancel()
			r.Close()
			m.vpnRetired.up += r.traffic.up.Load()
			m.vpnRetired.down += r.traffic.down.Load()
			delete(m.vpnRoutes, v)
		}
	}
}
func VPNRouteUses(raw string, i Instance) bool {
	var v vpnChoice
	return providerJSON(raw, &v) && v.matches(i) && (v.Server == "" || v.Server == i.Name)
}

func (m *Manager) VPNQuality() map[string]uint64 {
	m.mu.Lock()
	defer m.mu.Unlock()
	up, down := m.vpnRetired.up, m.vpnRetired.down
	var ready, total uint64
	for name, i := range m.instances {
		if id, _ := ProviderOf(i); id != "" {
			total++
			if j := m.jobs[name]; j != nil && j.ready && j.alive() {
				ready++
			}
		}
	}
	for _, r := range m.vpnRoutes {
		up += r.traffic.up.Load()
		down += r.traffic.down.Load()
	}
	return map[string]uint64{"up": up, "down": down, "ready": ready, "total": total}
}
