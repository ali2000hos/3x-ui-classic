package coremgr

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/shirou/gopsutil/v4/process"
)

type Instance struct {
	Name, Kind, Version, Previous      string
	Port                               int
	Enabled, AutoRestart, RulesApplied bool
	Options                            map[string]string
}
type State struct {
	Instance
	Proxy, Running, Ready bool
	PID                   int
	CPU                   float64
	RSS                   uint64
	Started, Retry        int64
	Events                []string
}
type Catalog struct {
	Kind, Title, Notice string
	Fields              []Field
	Versions, Installed []string
	Network             bool
}
type Snapshot struct {
	Cores     []Catalog
	Instances []State
	OS, Arch  string
}
type child struct {
	cmd              *exec.Cmd
	done             chan struct{}
	monitor          *process.Process
	retry, started   time.Time
	ready, attempted bool
	failures         int
	events           []string
}
type Manager struct {
	mu        sync.Mutex
	root      string
	closed    bool
	instances map[string]Instance
	jobs      map[string]*child
	busy      map[string]bool
}

var valid = regexp.MustCompile("^[a-zA-Z0-9][a-zA-Z0-9_-]{0,39}$")

func New(root string) (*Manager, error) {
	root, e := filepath.Abs(root)
	if e != nil {
		return nil, e
	}
	m := &Manager{root: root, instances: map[string]Instance{}, jobs: map[string]*child{}, busy: map[string]bool{}}
	b, e := os.ReadFile(filepath.Join(root, "instances.json"))
	if errors.Is(e, os.ErrNotExist) {
		return m, nil
	}
	if e != nil {
		return nil, e
	}
	var list []Instance
	if e = json.Unmarshal(b, &list); e != nil {
		return nil, e
	}
	for _, i := range list {
		if _, ok := m.instances[i.Name]; ok {
			return nil, errors.New("duplicate name")
		}
		// the name becomes a data path; anything else wrong only keeps this instance from starting
		if !valid.MatchString(i.Name) {
			return nil, errors.New("invalid instance name")
		}
		c := &child{}
		if e = m.validate(i); e != nil {
			c.event("invalid saved settings: " + e.Error())
		}
		m.instances[i.Name] = i
		m.jobs[i.Name] = c
	}
	return m, nil
}
func (m *Manager) validate(i Instance) error {
	if !valid.MatchString(i.Name) || i.Port < 1024 || i.Port > 65535 {
		return errors.New("invalid name or port (1024–65535)")
	}
	if _, e := find(i.Kind, i.Version); e != nil {
		return e
	}
	for _, other := range m.instances {
		if other.Name != i.Name && other.Port == i.Port {
			return errors.New("port already assigned")
		}
	}
	return drivers[i.Kind].Validate(i)
}
func (m *Manager) persist(i Instance, del bool) error {
	list := []Instance{}
	for _, v := range m.instances {
		if i.Name != v.Name {
			list = append(list, v)
		}
	}
	if !del {
		list = append(list, i)
	}
	if len(list) > 64 {
		return errors.New("up to 64 instances")
	}
	b, e := json.Marshal(list)
	if e != nil {
		return e
	}
	if e = os.MkdirAll(m.root, 0700); e != nil {
		return e
	}
	f, e := os.CreateTemp(m.root, ".state")
	if e != nil {
		return e
	}
	defer os.Remove(f.Name())
	_, e = f.Write(b)
	if e == nil {
		e = f.Sync()
	}
	ce := f.Close()
	if e != nil {
		return e
	}
	if ce != nil {
		return ce
	}
	return os.Rename(f.Name(), filepath.Join(m.root, "instances.json"))
}
func (c *child) event(s string) {
	c.events = append(c.events, time.Now().UTC().Format(time.RFC3339)+" "+s)
	if len(c.events) > 80 {
		c.events = slices.Clone(c.events[1:])
	}
}
func (c *child) alive() bool {
	if c.cmd == nil {
		return false
	}
	select {
	case <-c.done:
		return false
	default:
		return true
	}
}
func (c *child) stop() {
	if c.alive() {
		terminate(c.cmd, c.done)
		c.event("stopped")
	}
	c.cmd = nil
	c.ready = false
	c.attempted = false
	c.failures = 0
	c.retry = time.Time{}
}
func addr(i Instance) string { return net.JoinHostPort("127.0.0.1", strconv.Itoa(i.Port)) }
func probe(i Instance) bool {
	conn, e := net.DialTimeout("tcp", addr(i), 300*time.Millisecond)
	if e != nil {
		return false
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(500 * time.Millisecond))
	if _, e = conn.Write([]byte{5, 1, 0}); e != nil {
		return false
	}
	var reply [2]byte
	_, e = io.ReadFull(conn, reply[:])
	return e == nil && reply == [2]byte{5, 0}
}
func (m *Manager) start(i Instance, c *child) error {
	if runtime.GOOS != "linux" {
		return errors.New("Linux required")
	}
	d := drivers[i.Kind]
	r, e := find(i.Kind, i.Version)
	if e != nil {
		return e
	}
	bin := m.bin(i.Kind, i.Version)
	if e = verify(bin, r); e != nil {
		return e
	}
	if d.Proxy(i) {
		l, e := net.Listen("tcp", addr(i))
		if e != nil {
			return errors.New("local port in use")
		}
		l.Close()
	}
	dir := filepath.Join(m.root, "data", i.Name)
	if e = os.MkdirAll(dir, 0700); e != nil {
		return e
	}
	spec, e := d.Prepare(i, dir, bin)
	if e != nil {
		return e
	}
	if spec.Check != nil {
		if e = spec.Check(); e != nil {
			return e
		}
	}
	exe := filepath.Join(bin, "core")
	if i.Kind == "tor" {
		exe = torPath
	}
	cmd := exec.Command(exe, spec.Args...)
	cmd.Dir = dir
	cmd.Env = append([]string{"PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin", "HOME=" + dir, "LANG=C"}, spec.Env...)
	isolate(cmd)
	if e = cmd.Start(); e != nil {
		return e
	}
	c.cmd = cmd
	c.started = time.Now()
	c.done = make(chan struct{})
	c.ready = false
	c.retry = time.Time{}
	c.attempted = true
	c.monitor, _ = process.NewProcess(int32(cmd.Process.Pid))
	c.event("started " + i.Version)
	go func(done chan struct{}) { cmd.Wait(); reapGroup(cmd); close(done) }(c.done)
	return nil
}
func (c *child) failed(reason string) {
	c.attempted = true
	c.ready = false
	c.failures = min(c.failures+1, 7)
	c.retry = time.Now().Add(time.Second << c.failures)
	c.event(reason)
}
func (m *Manager) Tick() {
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return
	}
	type check struct {
		i   Instance
		cmd *exec.Cmd
	}
	var checks []check
	for name, i := range m.instances {
		c := m.jobs[name]
		if !i.Enabled {
			continue
		}
		if c.alive() {
			if time.Since(c.started) > time.Minute {
				c.failures = 0
			}
			if drivers[i.Kind].Proxy(i) {
				checks = append(checks, check{i, c.cmd})
			}
			continue
		}
		if c.cmd != nil {
			code := c.cmd.ProcessState.ExitCode()
			c.cmd = nil
			c.failed(fmt.Sprintf("exited unexpectedly (code %d)", code))
			continue
		}
		if c.attempted && (!i.AutoRestart || time.Now().Before(c.retry)) {
			continue
		}
		e := m.validate(i)
		if e == nil {
			e = m.start(i, c)
		}
		if e != nil {
			c.failed("start failed: " + e.Error())
		}
	}
	m.mu.Unlock()
	var wg sync.WaitGroup
	for _, t := range checks {
		wg.Go(func() {
			ok := probe(t.i)
			m.mu.Lock()
			defer m.mu.Unlock()
			if c := m.jobs[t.i.Name]; c != nil && c.cmd == t.cmd && c.alive() {
				if c.ready != ok {
					c.event(fmt.Sprintf("SOCKS ready: %t", ok))
				}
				c.ready = ok
			}
		})
	}
	wg.Wait()
}
func (m *Manager) Close() {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.closed = true
	var wg sync.WaitGroup
	for _, c := range m.jobs {
		wg.Go(c.stop)
	}
	wg.Wait()
}
func (m *Manager) Snapshot() Snapshot {
	m.mu.Lock()
	defer m.mu.Unlock()
	s := Snapshot{OS: runtime.GOOS, Arch: runtime.GOARCH, Cores: []Catalog{}, Instances: []State{}}
	for _, d := range drivers {
		k := Catalog{Kind: d.Kind, Title: d.Title, Notice: d.Notice, Fields: d.Fields, Versions: []string{}, Installed: []string{}, Network: d.Network != nil}
		for _, r := range d.Releases {
			k.Versions = append(k.Versions, r.Version)
			if _, e := os.Stat(filepath.Join(m.bin(d.Kind, r.Version), "manifest.json")); (d.Kind == "tor" && installedTor() == nil) || (d.Kind != "tor" && e == nil) {
				k.Installed = append(k.Installed, r.Version)
			}
		}
		s.Cores = append(s.Cores, k)
	}
	for n, i := range m.instances {
		c := m.jobs[n]
		d := drivers[i.Kind]
		opts := map[string]string{}
		for _, f := range d.Fields {
			if !f.Secret {
				opts[f.Key] = i.Options[f.Key]
			}
		}
		i.Options = opts
		st := State{Instance: i, Events: slices.Clone(c.events), Proxy: m.IsProxy(i), Running: c.alive()}
		if st.Running {
			st.PID = c.cmd.Process.Pid
			st.Ready = c.ready
			st.Started = c.started.Unix()
			if p := c.monitor; p != nil {
				st.CPU, _ = p.Percent(0)
				if mi, e := p.MemoryInfo(); e == nil {
					st.RSS = mi.RSS
				}
			}
		} else if i.AutoRestart && !c.retry.IsZero() {
			st.Retry = c.retry.Unix()
		}
		s.Instances = append(s.Instances, st)
	}
	slices.SortFunc(s.Cores, func(a, b Catalog) int { return strings.Compare(a.Kind, b.Kind) })
	slices.SortFunc(s.Instances, func(a, b State) int { return strings.Compare(a.Name, b.Name) })
	return s
}
