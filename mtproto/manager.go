package mtproto

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"maps"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/mhsanaei/3x-ui/v2/logger"
	"github.com/mhsanaei/3x-ui/v2/sidecar"
	"github.com/mhsanaei/3x-ui/v2/xray"
)

type managed struct {
	proc     *sidecar.Process
	inst     Instance
	shape    string // the config without the secrets: a change needs a restart
	apiPort  int
	apiToken string
	// last holds the counters already reported, by email
	last map[string][2]int64
	// ips holds email -> address -> when it was first seen connected
	ips map[string]map[string]int64
}

// Manager owns the running mtg processes, one per inbound.
type Manager struct {
	mu      sync.Mutex
	procs   map[int]*managed
	stopped bool
	swept   bool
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
	cur.proc.Stop()
	_ = os.Remove(configPath(filepath.Dir(cur.proc.Binary()), id))
	delete(m.procs, id)
}

func configPath(binDir string, id int) string {
	return filepath.Join(binDir, fmt.Sprintf("mtg-%d.toml", id))
}

// Reconcile makes the running processes match the instances.
func (m *Manager) Reconcile(binary string, desired []Instance) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.stopped {
		return
	}
	if !m.swept {
		m.swept = true
		sidecar.KillOrphans(binary)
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
	bare := inst
	bare.Secrets, bare.Tag = nil, ""
	shape := bare.config(0, "")
	if cur := m.procs[inst.Id]; cur != nil {
		if cur.proc.Running() && cur.shape == shape {
			if maps.Equal(cur.inst.Secrets, inst.Secrets) {
				cur.inst = inst
				return nil
			}
			// new secrets go in without cutting the other clients off
			if err := writeConfig(binary, inst, cur.apiPort, cur.apiToken); err != nil {
				return err
			}
			if putSecrets(cur.apiPort, cur.apiToken, inst.Secrets) {
				cur.inst = inst
				return nil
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
	if err := writeConfig(binary, inst, apiPort, apiToken); err != nil {
		return err
	}
	proc, err := sidecar.Start(fmt.Sprintf("mtproto inbound %d", inst.Id), binary, "run", configPath(filepath.Dir(binary), inst.Id))
	if err != nil {
		_ = os.Remove(configPath(filepath.Dir(binary), inst.Id))
		return err
	}
	m.procs[inst.Id] = &managed{
		proc: proc, inst: inst, shape: shape, apiPort: apiPort, apiToken: apiToken,
		last: map[string][2]int64{},
	}
	return nil
}

// writeConfig keeps the file private: it holds every client's secret.
func writeConfig(binary string, inst Instance, apiPort int, apiToken string) error {
	path := configPath(filepath.Dir(binary), inst.Id)
	tmp, err := os.CreateTemp(filepath.Dir(path), ".mtg-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err = tmp.WriteString(inst.config(apiPort, apiToken)); err != nil {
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

func apiCall(method, path string, port int, token string, body []byte) (*http.Response, error) {
	req, err := http.NewRequest(method, fmt.Sprintf("http://127.0.0.1:%d%s", port, path), bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")
	return (&http.Client{Timeout: 3 * time.Second}).Do(req)
}

func putSecrets(port int, token string, secrets map[string]string) bool {
	entries := map[string]map[string]string{}
	for email, secret := range secrets {
		entries[email] = map[string]string{"secret": secret}
	}
	body, err := json.Marshal(map[string]any{"secrets": entries})
	if err != nil {
		return false
	}
	resp, err := apiCall(http.MethodPut, "/secrets", port, token, body)
	if err != nil {
		return false
	}
	resp.Body.Close()
	return resp.StatusCode == http.StatusOK
}

// userStats is one user of mtg-multi's /stats; "in" is what the client sent.
type userStats struct {
	BytesIn   int64    `json:"bytes_in"`
	BytesOut  int64    `json:"bytes_out"`
	ActiveIPs []string `json:"active_ips"`
}

// Collect returns what every client has used since the previous call, and the tag
// of the inbound each entry belongs to.
func (m *Manager) Collect() ([]*xray.ClientTraffic, []*xray.Traffic) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var clients []*xray.ClientTraffic
	var inbounds []*xray.Traffic
	now := time.Now().Unix()
	for _, cur := range m.procs {
		var stats struct {
			Users map[string]userStats `json:"users"`
		}
		ips := map[string]map[string]int64{}
		resp, err := apiCall(http.MethodGet, "/stats", cur.apiPort, cur.apiToken, nil)
		if err == nil {
			err = json.NewDecoder(resp.Body).Decode(&stats)
			resp.Body.Close()
		}
		if err != nil {
			cur.ips = nil // nothing is known about who is connected now
			continue
		}
		// a routed inbound is already counted at the core's SOCKS server
		total := &xray.Traffic{IsInbound: true, Tag: cur.inst.Tag}
		for email, user := range stats.Users {
			last := cur.last[email]
			// counters start at zero with the process; one that went back was reset
			up, down := user.BytesIn-last[0], user.BytesOut-last[1]
			if up < 0 || down < 0 {
				up, down = user.BytesIn, user.BytesOut
			}
			cur.last[email] = [2]int64{user.BytesIn, user.BytesOut}
			if up > 0 || down > 0 {
				clients = append(clients, &xray.ClientTraffic{Email: email, Up: up, Down: down})
				total.Up += up
				total.Down += down
			}
			for _, ip := range user.ActiveIPs {
				// a loopback address is a relay in front of mtg, not a client
				if addr, err := netip.ParseAddr(ip); err != nil || addr.IsLoopback() {
					continue
				}
				since, known := cur.ips[email][ip]
				if !known {
					since = now
				}
				if ips[email] == nil {
					ips[email] = map[string]int64{}
				}
				ips[email][ip] = since
			}
		}
		cur.ips = ips
		if cur.inst.SocksPort == 0 && total.Up+total.Down > 0 {
			inbounds = append(inbounds, total)
		}
	}
	return clients, inbounds
}

// ClientIPs returns the addresses connected at the last Collect, as
// email -> address -> when the address was first seen.
func (m *Manager) ClientIPs() map[string]map[string]int64 {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := map[string]map[string]int64{}
	for _, cur := range m.procs {
		for email, ips := range cur.ips {
			if out[email] == nil {
				out[email] = map[string]int64{}
			}
			maps.Copy(out[email], ips)
		}
	}
	return out
}
