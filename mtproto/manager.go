package mtproto

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/mhsanaei/3x-ui/v2/logger"
	"github.com/mhsanaei/3x-ui/v2/sidecar"
	"github.com/mhsanaei/3x-ui/v2/xray"
)

type managed struct {
	proc        *sidecar.Process
	inst        Instance
	metricsPort int
	apiPort     int
	apiToken    string
	domains     []string // cover domains the process was started with
	// last holds the counters already reported, by email
	last map[string][2]int64
}

// sessions is who one inbound served at its last sample.
type sessions struct {
	at     time.Time
	counts map[string]int
	// ips holds email -> address -> when it was first seen connected
	ips map[string]map[string]int64
}

// Manager owns the running telemt processes, one per inbound.
type Manager struct {
	mu      sync.Mutex
	procs   map[int]*managed
	stopped bool
	swept   bool

	sampling sync.Mutex // one Sample at a time: an older answer must not follow a newer one

	// usage guards what is below and is never held while waiting for a process, so
	// that the accounting of every other core goes on
	usage    sync.Mutex
	sessions map[int]sessions
	// traffic sampled but not yet handed out by Collect
	clients  map[string]*xray.ClientTraffic
	inbounds []*xray.Traffic
}

// Default is the panel's manager.
var Default = &Manager{procs: map[int]*managed{}}

// Open lets Reconcile start processes again after StopAll.
func (m *Manager) Open() {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.stopped = false
}

// StopAll ends every process and keeps Reconcile from starting new ones.
func (m *Manager) StopAll() {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.stopped = true
	for id, cur := range m.procs {
		m.stopLocked(id, cur)
	}
}

func (m *Manager) stopLocked(id int, cur *managed) {
	if cur.proc.Running() { // the counters end with the process
		users, err := cur.sample(context.Background(), cur.names())
		m.record(id, cur, users, err)
	}
	cur.proc.Stop()
	m.usage.Lock()
	delete(m.sessions, id)
	m.usage.Unlock()
	_ = os.Remove(configPath(filepath.Dir(cur.proc.Binary()), id))
	delete(m.procs, id)
}

func configPath(binDir string, id int) string {
	return filepath.Join(binDir, fmt.Sprintf("telemt-%d.toml", id))
}

// Sweep ends, once, the processes that an earlier panel left running from any version under dir.
func (m *Manager) Sweep(dir string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.swept {
		m.swept = true
		sidecar.KillOrphans(dir)
	}
}

// Reconcile makes the running processes match the instances.
func (m *Manager) Reconcile(binary string, desired []Instance) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.stopped {
		return
	}
	wanted := map[int]bool{}
	for _, inst := range desired {
		wanted[inst.Id] = true
	}
	// stop first, so a port that moved from one inbound to another is free
	for id, cur := range m.procs {
		if !wanted[id] {
			m.stopLocked(id, cur)
		}
	}
	for _, inst := range desired {
		if err := m.ensureLocked(binary, inst); err != nil {
			logger.Warningf("mtproto: inbound %d: %v", inst.Id, err)
		}
	}
}

func (m *Manager) ensureLocked(binary string, inst Instance) error {
	if cur := m.procs[inst.Id]; cur != nil {
		if cur.proc.Running() && cur.proc.Binary() == binary {
			if reflect.DeepEqual(cur.inst, inst) {
				return nil
			}
			if cur.reloadable(inst) {
				// new accounts go in without cutting the other clients off
				if err := writeConfig(binary, inst, cur.apiPort, cur.apiToken, cur.metricsPort); err != nil {
					return err
				}
				if cur.reloaded() {
					// a removed client may have used traffic no sample has seen
					for email := range cur.inst.Secrets {
						if _, ok := cur.last[email]; !ok {
							cur.last[email] = [2]int64{}
						}
					}
					cur.inst = inst
					return nil
				}
			}
		}
		m.stopLocked(inst.Id, cur)
	}
	apiPort, err := freePort()
	if err != nil {
		return err
	}
	token := make([]byte, 16)
	if _, err := rand.Read(token); err != nil {
		return err
	}
	apiToken := hex.EncodeToString(token)
	metrics, err := freePort()
	if err != nil {
		return err
	}
	if metrics == apiPort {
		return fmt.Errorf("local port collision")
	}
	dir := filepath.Join(filepath.Dir(binary), fmt.Sprintf("state-%d", inst.Id))
	if err = os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	if err := writeConfig(binary, inst, apiPort, apiToken, metrics); err != nil {
		return err
	}
	proc, err := sidecar.Start(fmt.Sprintf("mtproto inbound %d", inst.Id), binary, "run", "--silent", "--data-path", dir, configPath(filepath.Dir(binary), inst.Id))
	if err != nil {
		_ = os.Remove(configPath(filepath.Dir(binary), inst.Id))
		return err
	}
	if inst.Debug {
		logger.Infof("Telemt inbound %d started with %d accounts, local routing=%t", inst.Id, len(inst.Secrets), inst.SocksPort != 0)
	}
	m.procs[inst.Id] = &managed{
		proc: proc, inst: inst, metricsPort: metrics, apiPort: apiPort, apiToken: apiToken, domains: inst.domains(),
		last: map[string][2]int64{},
	}
	return nil
}

// reloadable reports whether only accounts differ: Telemt rereads nothing else, so
// any other change needs a restart.
func (c *managed) reloadable(inst Instance) bool {
	for _, domain := range inst.domains() {
		if !slices.Contains(c.domains, domain) {
			return false
		}
	}
	was := c.inst
	was.Tag, was.Debug, was.Secrets, was.Limits, was.IPs = inst.Tag, inst.Debug, inst.Secrets, inst.Limits, inst.IPs
	return reflect.DeepEqual(was, inst)
}

// reloaded waits until Telemt runs with the file as it is now.
func (c *managed) reloaded() bool {
	for deadline := time.Now().Add(5 * time.Second); c.proc.Running() && time.Now().Before(deadline); time.Sleep(50 * time.Millisecond) {
		body, err := localGet(context.Background(), c.apiPort, "/v1/config/state?sections=logging", c.apiToken)
		if err != nil {
			continue
		}
		var r struct {
			Data struct {
				Current bool `json:"watcher_matches_desired"`
				Watcher struct{ Phase string }
			}
		}
		err = json.NewDecoder(io.LimitReader(body, 4<<20)).Decode(&r)
		body.Close()
		if err != nil || !r.Data.Current {
			continue
		}
		switch r.Data.Watcher.Phase {
		case "rejected", "publication_failed":
			return false
		case "initial", "published", "published_partial", "unchanged", "retained", "source_refreshed":
			return true
		}
	}
	return false
}

// writeConfig keeps the file private: it holds every client's secret.
func writeConfig(binary string, inst Instance, apiPort int, apiToken string, metrics int) error {
	path := configPath(filepath.Dir(binary), inst.Id)
	tmp, err := os.CreateTemp(filepath.Dir(path), ".telemt-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err = tmp.WriteString(inst.config(apiPort, apiToken, metrics)); err != nil {
		tmp.Close()
		return err
	}
	if err = tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}

func freePort() (int, error) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return 0, err
	}
	defer l.Close()
	return l.Addr().(*net.TCPAddr).Port, nil
}

// Collect returns what every client has used since the previous call, up to the last
// Sample, and the tag of the inbound each entry belongs to.
func (m *Manager) Collect() ([]*xray.ClientTraffic, []*xray.Traffic) {
	m.usage.Lock()
	defer m.usage.Unlock()
	clients, inbounds := slices.Collect(maps.Values(m.clients)), m.inbounds
	m.clients, m.inbounds = nil, nil
	return clients, inbounds
}

// Sample reads the counters of every process.
func (m *Manager) Sample() {
	m.sampling.Lock()
	defer m.sampling.Unlock()
	type poll struct {
		id    int
		cur   *managed
		names map[string]string
		users map[string]*userStats
		err   error
	}
	var polls []*poll
	m.mu.Lock()
	for id, cur := range m.procs {
		polls = append(polls, &poll{id: id, cur: cur, names: cur.names()})
	}
	m.mu.Unlock()
	sidecar.Poll(polls, func(ctx context.Context, p *poll) { p.users, p.err = p.cur.sample(ctx, p.names) })
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, p := range polls {
		if m.procs[p.id] == p.cur { // a stop took its own, newer sample
			m.record(p.id, p.cur, p.users, p.err)
		}
	}
}

// record adds a sample to the traffic to hand out. Calling code holds m.mu.
func (m *Manager) record(id int, cur *managed, users map[string]*userStats, err error) {
	m.usage.Lock()
	defer m.usage.Unlock()
	if err != nil {
		delete(m.sessions, id)
		return
	}
	now := time.Now()
	known := m.sessions[id].ips
	seen := sessions{at: now, counts: map[string]int{}, ips: map[string]map[string]int64{}}
	// a routed inbound is already counted at the core's SOCKS server
	total := &xray.Traffic{IsInbound: true, Tag: cur.inst.Tag}
	// Telemt forgets a client after a day without traffic and counts from zero again;
	// above 4096 clients it leaves some out without forgetting them
	if len(cur.last) < 4096 {
		maps.DeleteFunc(cur.last, func(email string, _ [2]int64) bool { return users[email] == nil })
	}
	for email, user := range users {
		seen.counts[email] = user.Count
		last := cur.last[email]
		// counters start at zero with the process; one that went back was reset
		up, down := user.BytesIn-last[0], user.BytesOut-last[1]
		if up < 0 {
			up = user.BytesIn
		}
		if down < 0 {
			down = user.BytesOut
		}
		cur.last[email] = [2]int64{user.BytesIn, user.BytesOut}
		if up > 0 || down > 0 {
			if m.clients == nil {
				m.clients = map[string]*xray.ClientTraffic{}
			}
			sum := m.clients[email]
			if sum == nil { // one entry each, the accounting reads only the last
				sum = &xray.ClientTraffic{Email: email}
				m.clients[email] = sum
			}
			sum.Up += up
			sum.Down += down
			total.Up += up
			total.Down += down
		}
		for _, ip := range user.ActiveIPs {
			// a loopback address is a relay in front of telemt, not a client
			if addr, err := netip.ParseAddr(ip); err != nil || addr.IsLoopback() {
				continue
			}
			since, ok := known[email][ip]
			if !ok {
				since = now.Unix()
			}
			if seen.ips[email] == nil {
				seen.ips[email] = map[string]int64{}
			}
			seen.ips[email][ip] = since
		}
	}
	if m.sessions == nil {
		m.sessions = map[int]sessions{}
	}
	m.sessions[id] = seen
	if cur.inst.SocksPort == 0 && total.Up+total.Down > 0 {
		m.inbounds = append(m.inbounds, total)
	}
}

// ClientIPs returns the addresses connected at the last Sample, as
// email -> address -> when the address was first seen.
func (m *Manager) ClientIPs() map[string]map[string]int64 {
	m.usage.Lock()
	defer m.usage.Unlock()
	out := map[string]map[string]int64{}
	for _, cur := range m.sessions {
		for email, ips := range cur.ips {
			if out[email] == nil {
				out[email] = map[string]int64{}
			}
			maps.Copy(out[email], ips)
		}
	}
	return out
}

type userStats struct {
	BytesIn, BytesOut int64
	Count             int
	ActiveIPs         []string
}

func localGet(ctx context.Context, port int, path, token string) (io.ReadCloser, error) {
	req, err := http.NewRequestWithContext(ctx, "GET", fmt.Sprintf("http://127.0.0.1:%d%s", port, path), nil)
	if err != nil {
		return nil, err
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	client := http.Client{Timeout: 1500 * time.Millisecond, Transport: &http.Transport{DisableKeepAlives: true}, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	res, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	if res.StatusCode != 200 {
		res.Body.Close()
		return nil, fmt.Errorf("local API status %d", res.StatusCode)
	}
	return res.Body, nil
}

// names maps the names Telemt knows to the clients of this process.
func (c *managed) names() map[string]string {
	names := map[string]string{}
	for email := range c.inst.Secrets {
		names[alias(email)] = email
	}
	for email := range c.last {
		names[alias(email)] = email
	}
	return names
}

func (c *managed) sample(ctx context.Context, names map[string]string) (map[string]*userStats, error) {
	out := map[string]*userStats{}
	body, e := localGet(ctx, c.metricsPort, "/metrics", "")
	if e != nil {
		return nil, e
	}
	defer body.Close()
	scan := bufio.NewScanner(io.LimitReader(body, 32<<20))
	seen := map[string]int{}
	for scan.Scan() {
		key, rest, ok := strings.Cut(scan.Text(), `{user="`)
		if !ok {
			continue
		}
		name, value, ok := strings.Cut(rest, `"} `)
		email := names[name]
		if !ok || email == "" {
			continue
		}
		n, err := strconv.ParseInt(strings.TrimSpace(value), 10, 64)
		if err != nil || n < 0 {
			continue
		}
		if out[email] == nil {
			out[email] = &userStats{}
		}
		u := out[email]
		switch key {
		case "telemt_user_octets_from_client_total":
			u.BytesIn = n
			seen[email] |= 1
		case "telemt_user_octets_to_client_total":
			u.BytesOut = n
			seen[email] |= 2
		case "telemt_user_connections_current":
			u.Count = int(n)
			seen[email] |= 4
		}
	}
	if e = scan.Err(); e != nil {
		return nil, e
	}
	for email := range out {
		if seen[email] != 7 {
			delete(out, email)
		}
	}
	ips, e := localGet(ctx, c.apiPort, "/v1/stats/users/active-ips", c.apiToken)
	if e == nil {
		defer ips.Close()
		var data struct {
			Data []struct {
				Username string
				IPs      []string `json:"active_ips"`
			}
		}
		if json.NewDecoder(io.LimitReader(ips, 4<<20)).Decode(&data) == nil {
			for _, row := range data.Data {
				if u := out[names[row.Username]]; u != nil {
					u.ActiveIPs = row.IPs
				}
			}
		}
	}
	return out, nil
}
func (m *Manager) Counts(id int) map[string]int {
	m.usage.Lock()
	defer m.usage.Unlock()
	if s, ok := m.sessions[id]; ok && time.Since(s.at) < time.Minute {
		return maps.Clone(s.counts)
	}
	return nil
}
func (m *Manager) Ready(id int) bool {
	m.mu.Lock()
	c := m.procs[id]
	m.mu.Unlock()
	if c == nil || !c.proc.Running() {
		return false
	}
	b, e := localGet(context.Background(), c.apiPort, "/v1/stats/users/active-ips", c.apiToken)
	if e != nil {
		return false
	}
	defer b.Close()
	var r struct{ Data []json.RawMessage }
	return json.NewDecoder(io.LimitReader(b, 4<<20)).Decode(&r) == nil && r.Data != nil
}
