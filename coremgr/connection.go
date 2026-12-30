package coremgr

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"time"
)

// ConnectionConfig is opt-in. The listener only affects clients explicitly
// pointed at it; it does not rewrite Xray routes or start a stopped instance.
type ConnectionConfig struct {
	Enabled, Monitor, Auto, Notify bool
	Port, Interval                 int
	Candidates                     []string
	Preferred                      string
}

type ConnectionStats struct {
	// Each process gets a fresh done channel even when restarted on the same port.
	generation                          <-chan struct{}
	passed                              int
	Name, Failure                       string
	Healthy                             bool
	SuccessRate, Score                  int
	LatencyMS, Bytes, SpeedBPS, Checked int64
	History                             []bool
}

type ConnectionSnapshot struct {
	Config     ConnectionConfig
	Active     string
	LastSwitch int64
	Stats      []ConnectionStats
	Events     []string
	Error      string
}

// All mutable state is protected by Manager.mu, including the bidirectional
// port and candidate checks in persist. No network I/O or callbacks run under
// that lock except acquiring a loopback listener before committing a change.
type ConnectionManager struct {
	m                      *Manager
	state                  ConnectionSnapshot
	notify                 func(from, to, reason string)
	listener               net.Listener
	stopRelay, stopMonitor context.CancelFunc
	wg                     sync.WaitGroup
	lastProbe, lastChange  time.Time
	measure                func(context.Context, string) ConnectionStats
}

func NewConnectionManager(m *Manager, notify func(from, to, reason string)) (*ConnectionManager, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed || m.connections != nil {
		return nil, errors.New("connection manager already attached or closed")
	}
	c := &ConnectionManager{m: m, notify: notify, measure: measureConnection}
	c.state = ConnectionSnapshot{Config: ConnectionConfig{Port: 10808, Interval: 300, Candidates: []string{}}, Stats: []ConnectionStats{}, Events: []string{}}
	m.connections = c
	data, err := os.ReadFile(c.path())
	if errors.Is(err, os.ErrNotExist) {
		return c, nil
	}
	var cfg ConnectionConfig
	if err != nil || json.Unmarshal(data, &cfg) != nil {
		err = errors.New("cannot read saved connection settings")
	} else {
		_, err = c.applyLocked(cfg, false)
	}
	// Keep legacy cores usable and allow an administrator to correct a bad
	// configuration or occupied port, without automatically rewriting the file.
	if err != nil {
		c.state.Error = err.Error()
	}
	return c, err
}

func (c *ConnectionManager) path() string { return filepath.Join(c.m.root, "connection.json") }

func (c *ConnectionManager) Close() {
	c.m.mu.Lock()
	if c.m.connections == c {
		c.m.connections = nil
		if c.stopMonitor != nil {
			c.stopMonitor()
		}
		if c.listener != nil {
			c.stopRelay()
			c.listener.Close()
		}
	}
	c.m.mu.Unlock()
	c.wg.Wait()
}

func (c *ConnectionManager) Snapshot() ConnectionSnapshot {
	c.m.mu.Lock()
	defer c.m.mu.Unlock()
	s := c.state
	s.Config.Candidates = slices.Clone(s.Config.Candidates)
	s.Events = slices.Clone(s.Events)
	s.Stats = slices.Clone(s.Stats)
	for k := range s.Stats {
		s.Stats[k].History = slices.Clone(s.Stats[k].History)
	}
	return s
}

// Called by Manager.persist with m.mu held.
func (m *Manager) validateConnectionChange(i Instance, del bool) error {
	if m.connections == nil {
		return nil
	}
	cfg := m.connections.state.Config
	if !cfg.Enabled {
		return nil
	}
	if !del && slices.Contains(instancePorts(i), cfg.Port) {
		return errors.New("port reserved by connection manager")
	}
	if slices.Contains(cfg.Candidates, i.Name) && (del || !m.IsProxy(i)) {
		return errors.New("remove the instance from connection candidates first")
	}
	return nil
}

func (c *ConnectionManager) validateLocked(cfg ConnectionConfig) error {
	if cfg.Port < 1024 || cfg.Port > 65535 || cfg.Interval < 60 || cfg.Interval > 3600 {
		return errors.New("connection port must be 1024–65535 and interval 60–3600 seconds")
	}
	if len(cfg.Candidates) > 8 {
		return errors.New("at most eight connection candidates")
	}
	if cfg.Preferred != "" && !valid.MatchString(cfg.Preferred) {
		return errors.New("invalid preferred connection")
	}
	for k, n := range cfg.Candidates {
		if !valid.MatchString(n) || slices.Contains(cfg.Candidates[:k], n) {
			return errors.New("invalid or duplicate connection candidate")
		}
		if cfg.Enabled && !c.m.IsProxy(c.m.instances[n]) {
			return errors.New("connection candidate must be a managed SOCKS5 client")
		}
	}
	if !cfg.Enabled {
		return nil
	}
	if !slices.Contains(cfg.Candidates, cfg.Preferred) {
		return errors.New("choose a preferred connection from the candidates")
	}
	if cfg.Auto && (!cfg.Monitor || len(cfg.Candidates) < 2) {
		return errors.New("automatic switching requires monitoring and two or more candidates")
	}
	for _, i := range c.m.instances {
		if slices.Contains(instancePorts(i), cfg.Port) {
			return errors.New("connection listener port already assigned")
		}
	}
	return nil
}

func (c *ConnectionManager) save(cfg ConnectionConfig) error {
	if err := os.MkdirAll(c.m.root, 0700); err != nil {
		return err
	}
	f, err := os.CreateTemp(c.m.root, ".connection-")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if err = json.NewEncoder(f).Encode(cfg); err == nil {
		err = f.Sync()
	}
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	return os.Rename(f.Name(), c.path())
}

func (c *ConnectionManager) Configure(cfg ConnectionConfig) error {
	c.m.mu.Lock()
	notify, err := c.applyLocked(cfg, true)
	c.m.mu.Unlock()
	if notify != nil {
		notify()
	}
	return err
}

func (c *ConnectionManager) applyLocked(cfg ConnectionConfig, save bool) (func(), error) {
	if c.m.closed || c.m.connections != c {
		return nil, errors.New("connection manager closed")
	}
	if cfg.Interval == 0 {
		cfg.Interval = 300
	}
	if !cfg.Enabled && cfg.Port == 0 {
		cfg.Port = 10808
	}
	if err := c.validateLocked(cfg); err != nil {
		return nil, err
	}
	old := c.state.Config
	var l net.Listener
	if cfg.Enabled && !c.m.paused("connection") {
		if c.listener != nil && cfg.Port == old.Port {
			l = c.listener
		} else {
			var err error
			l, err = net.Listen("tcp4", addr(Instance{Port: cfg.Port}))
			if err != nil {
				if !save {
					// A valid persisted configuration may temporarily fail to bind.
					// Expose an inactive draft for correction, preserving the disk copy.
					cfg.Enabled = false
					c.state.Config = cfg
				}
				return nil, errors.New("connection listener port unavailable")
			}
		}
	}
	if save {
		if err := c.save(cfg); err != nil {
			if l != nil && l != c.listener {
				l.Close()
			}
			return nil, errors.New("cannot save connection settings")
		}
	}
	if c.listener != l {
		if c.listener != nil {
			c.stopRelay()
			c.listener.Close()
		}
		c.listener = l
		if l != nil {
			ctx, cancel := context.WithCancel(context.Background())
			c.stopRelay = cancel
			c.wg.Go(func() { c.accept(ctx, l) })
		}
	}
	cfg.Candidates = append([]string{}, cfg.Candidates...)
	c.state.Config = cfg
	c.state.Error = ""
	stats := make([]ConnectionStats, 0, len(cfg.Candidates))
	for _, name := range cfg.Candidates {
		item := ConnectionStats{Name: name, History: []bool{}}
		if old.Enabled && old.Monitor && cfg.Enabled && cfg.Monitor {
			for _, prev := range c.state.Stats {
				if prev.Name == name {
					item = prev
					break
				}
			}
		}
		stats = append(stats, item)
	}
	c.state.Stats = stats
	if c.stopMonitor != nil {
		c.stopMonitor()
		c.stopMonitor = nil
	}
	if cfg.Enabled && cfg.Monitor && l != nil {
		ctx, cancel := context.WithCancel(context.Background())
		c.stopMonitor = cancel
		c.wg.Go(func() { c.monitor(ctx) })
	}
	if l == nil {
		c.state.Active = ""
		return nil, nil
	}
	if !cfg.Auto || !old.Auto || old.Preferred != cfg.Preferred || !slices.Contains(cfg.Candidates, c.state.Active) {
		return c.selectLocked(cfg.Preferred, "manual", time.Now()), nil
	}
	return nil, nil
}

func (c *ConnectionManager) selectLocked(name, reason string, now time.Time) func() {
	from := c.state.Active
	if from == name {
		return nil
	}
	c.state.Active = name
	c.state.LastSwitch = now.Unix()
	// Do not delay the very first failover when the initial choice is down.
	if from == "" {
		c.lastChange = time.Time{}
	} else {
		c.lastChange = now
	}
	line := fmt.Sprintf("%s %s %s -> %s", now.UTC().Format(time.RFC3339), reason, from, name)
	c.state.Events = append(c.state.Events, line)
	if len(c.state.Events) > 32 {
		c.state.Events = c.state.Events[1:]
	}
	if from != "" && c.state.Config.Notify && c.notify != nil {
		return func() { c.notify(from, name, reason) }
	}
	return nil
}

func (c *ConnectionManager) targetLocked(name string) string {
	job := c.m.jobs[name]
	if c.m.closed || c.m.connections != c || job == nil || !job.alive() {
		return ""
	}
	return addr(c.m.instances[name])
}
