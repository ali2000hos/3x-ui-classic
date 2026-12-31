package coremgr

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/shirou/gopsutil/v4/process"
)

type Instance struct {
	remoteIndex                        int    // one-based runtime selection from a parsed multi-remote file
	resolvedPeer                       string // ephemeral subscription destination, never accepted from JSON
	Name, Kind, Version, Previous      string
	Port                               int
	Enabled, AutoRestart, RulesApplied bool
	Options                            map[string]string
}
type State struct {
	DynamicVPN              bool
	PlanSession, PlanPublic bool
	PlanSyncHours           int
	PlanSyncStatus          string
	PlanUsed, PlanLimit     int64
	PlanServers             int   `json:",omitempty"`
	PlanUpdated             int64 `json:",omitempty"`
	Instance
	Proxy, Running, Ready bool
	FirefoxUsage          *FirefoxUsage `json:",omitempty"`
	FirefoxExpires        int64         `json:",omitempty"`
	PID                   int
	CPU                   float64
	RSS                   uint64
	Started, Retry        int64
	Events                []string
}
type Catalog struct {
	HasReadiness        bool
	ActiveVersion       string
	Kind, Title, Notice string
	Fields              []Field
	Versions, Installed []string
	Network             bool
}
type Snapshot struct {
	Maintenance map[string]bool
	Cores       []Catalog
	Instances   []State
	OS, Arch    string
}
type child struct {
	exits            map[bool]*dynamicExit
	checkpointFailed atomic.Bool
	gostObserver     *gostObserver
	cmd              *exec.Cmd
	done             chan struct{}
	access           vpnAccess
	monitor          *process.Process
	retry, started   time.Time
	relayTried       time.Time // VPN Gate only, see vpnGateCheck
	relaySeen        time.Time
	ready, attempted bool
	failures         int
	events           []string
}
type Manager struct {
	catalogClient                     *http.Client
	syncing                           map[string]context.CancelFunc
	catalogs                          map[string][]byte
	nordLogin, surfLogin, protonLogin providerSignIn
	windLogin                         providerSignIn
	wsInvalid                         map[string]bool // guarded by windLogin
	firefox                           providerSignIn
	vpnRoutes                         map[vpnChoice]*vpnRelay
	vpnRetired                        struct{ up, down uint64 } // traffic of closed relays
	maintenance                       map[string]bool
	connections                       *ConnectionManager
	mu                                sync.Mutex
	root                              string
	vault                             *providerVault
	workspaceMu                       sync.Mutex
	workspaces                        *os.File // locked directory in RAM, see workspace
	closed                            bool
	instances                         map[string]Instance
	jobs                              map[string]*child
	busy                              map[string]bool
}

var valid = regexp.MustCompile("^[a-zA-Z0-9][a-zA-Z0-9_-]{0,39}$")

func New(root string) (*Manager, error) {
	root, e := filepath.Abs(root)
	if e != nil {
		return nil, e
	}
	m := &Manager{root: root, instances: map[string]Instance{}, jobs: map[string]*child{}, busy: map[string]bool{}}
	m.sweepWorkspaces()
	m.maintenance = map[string]bool{}
	if b, err := os.ReadFile(filepath.Join(root, "maintenance.json")); err == nil {
		if json.Unmarshal(b, &m.maintenance) != nil || m.maintenance == nil {
			return nil, errors.New("invalid maintenance settings")
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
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
	migrate, e := m.openProfiles(list)
	if e != nil {
		return nil, e
	}
	for _, i := range list {
		if _, ok := m.instances[i.Name]; ok {
			return nil, errors.New("duplicate name")
		}
		// the name becomes a data path; anything else wrong only keeps this instance from starting
		if !valid.MatchString(i.Name) || i.Kind == SingBox || i.Kind == MieruServer {
			return nil, errors.New("invalid instance name")
		}
		c := &child{}
		if e = m.validate(i); e != nil {
			c.event("invalid saved settings: " + e.Error())
		}
		m.instances[i.Name] = i
		m.jobs[i.Name] = c
	}
	if err := validateCredentialLinks(m.instances); err != nil {
		return nil, err
	}
	var failed error
	if migrate {
		failed = m.saveProfiles(list)
	}
	// One unreadable profile must not stop unrelated cores. launchFirefox and
	// launchAether repeat the migration and refuse to start until it succeeds.
	for _, i := range m.instances {
		err := failed
		switch {
		case err != nil:
		case i.Kind == "firefox":
			err = m.migrateFirefox(i)
		case i.Kind == "aether":
			err = m.migrateAether(i)
		}
		if err != nil && protected(i) {
			m.jobs[i.Name].event("profile encryption failed: " + err.Error())
		}
	}
	return m, nil
}
func (m *Manager) validate(i Instance) error {
	if !valid.MatchString(i.Name) || i.Port < 1 || i.Port < 1024 && i.Kind != SingBox && i.Kind != "trusttunnel-server" && !dnsServer(i.Kind) || i.Port > 65535 {
		return errors.New("invalid name or port (1024–65535)")
	}
	if _, e := find(i.Kind, i.Version); e != nil {
		return e
	}
	if i.Kind == VPN {
		if err := validatePlan(i); err != nil {
			return err
		}
	}
	if err := drivers[i.Kind].Validate(i); err != nil {
		return err
	}
	if i.Kind == SingBox {
		if err := m.validateConnectionChange(i, false); err != nil {
			return err
		}
	}
	requested := instancePorts(i)
	for _, other := range m.instances {
		// Mieru has one port per instance; TCP and UDP can share its number.
		if other.Name == i.Name || i.Kind == MieruServer && other.Kind == MieruServer && i.Options["protocol"] != other.Options["protocol"] {
			continue
		}
		for _, port := range instancePorts(other) {
			if slices.Contains(requested, port) {
				return fmt.Errorf("port already assigned: %d", port)
			}
		}
	}
	return nil
}
func (m *Manager) persist(i Instance, del bool) error {
	if err := m.validateConnectionChange(i, del); err != nil {
		return err
	}
	list := m.profiles(i.Name)
	if !del {
		list = append(list, i)
	}
	if len(list) > maxProfiles {
		return errProfiles
	}
	return m.saveProfiles(list)
}

const maxProfiles = 64

var errProfiles = errors.New("up to 64 instances")

// The saved instances other than skip. The cores of inbounds are not among them:
// they come from the database and do not use up the limit.
func (m *Manager) profiles(skip string) []Instance {
	list := []Instance{}
	for _, v := range m.instances {
		if skip != v.Name && !accountServer(v.Kind) && v.Kind != SingBox {
			list = append(list, v)
		}
	}
	return list
}
func (m *Manager) writeState(file string, value any) error {
	b, e := json.Marshal(value)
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
	return os.Rename(f.Name(), filepath.Join(m.root, file))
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
	c.stopExits()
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
	wait, e := m.launch(i, c)
	if e != nil || wait == nil {
		return e
	}
	if e = wait(); e != nil {
		c.stop()
		return e
	}
	c.ready = true
	m.dropMitaFiles(i)
	return nil
}

// settle finishes a launch without m.mu, which calling code holds before and after:
// a core that does not come up must not stop the work on the others. It reports
// whether the launch still counts, or somebody stopped the core meanwhile.
func (m *Manager) settle(i Instance, c *child, wait func() error) (error, bool) {
	if wait == nil {
		return nil, true
	}
	cmd, done := c.cmd, c.done
	m.mu.Unlock()
	e := wait()
	if e != nil {
		(&child{cmd: cmd, done: done}).stop() // c itself is not ours here
	}
	m.mu.Lock()
	if c.cmd != cmd {
		return e, false
	}
	if e != nil {
		c.stop()
		return e, true
	}
	c.ready = c.alive()
	m.dropMitaFiles(i)
	return nil, true
}

// launch starts the process of a core. wait returns when the core serves or cannot;
// it uses nothing of c and is nil for a core that nobody waits for.
func (m *Manager) launch(i Instance, c *child) (wait func() error, e error) {
	if runtime.GOOS != "linux" {
		return nil, errors.New("Linux required")
	}
	d := drivers[i.Kind]
	r, e := find(i.Kind, i.Version)
	if e != nil {
		return nil, e
	}
	bin := m.bin(i.Kind, i.Version)
	if e = verify(bin, r); e != nil {
		return nil, e
	}
	if d.Proxy(i) {
		l, e := net.Listen("tcp", addr(i))
		if e != nil {
			return nil, errors.New("local port in use")
		}
		l.Close()
	}
	dir := filepath.Join(m.root, "data", i.Name)
	if e = os.MkdirAll(dir, 0700); e != nil {
		return nil, e
	}
	var spec Launch
	switch i.Kind {
	case "firefox":
		spec, e = m.launchFirefox(i, dir, c)
	case "aether":
		spec, e = m.launchAether(i, dir, bin, c)
	default:
		spec, e = d.Prepare(i, dir, bin)
	}
	if e != nil {
		return nil, e
	}
	if spec.cleanup != nil {
		defer func() {
			if e != nil {
				spec.cleanup()
			}
		}()
	}
	if spec.gostObserver != nil {
		defer func() {
			if e != nil {
				spec.gostObserver.close()
			}
		}()
	}
	if spec.Check != nil {
		if e = spec.Check(); e != nil {
			return nil, e
		}
	}
	exe := filepath.Join(bin, "core")
	if i.Kind == "tor" {
		exe = torPath
	} else if i.Kind == "openvpn-server" {
		exe = hostOpenVPN
	} else if i.Kind == "ipsec" {
		exe = "/proc/self/exe"
	}
	cmd := exec.Command(exe, spec.Args...)
	cmd.Dir = dir
	if i.Kind == SingBox {
		cmd.Stdin = strings.NewReader(i.Options["config"])
	} else if spec.stdin != "" {
		cmd.Stdin = strings.NewReader(spec.stdin)
	}
	cmd.Env = append([]string{"PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin", "HOME=" + dir, "LANG=C"}, spec.Env...)
	isolate(cmd)
	if i.Kind == MieruServer {
		isolateMita(cmd, dir)
	}
	done := make(chan struct{})
	if spec.connectOnly != 0 {
		e = startConfined(cmd, spec.connectOnly, done)
	} else {
		e = cmd.Start()
	}
	if e != nil {
		m.dropMitaFiles(i)
		return nil, e
	}
	c.gostObserver = spec.gostObserver
	c.cmd = cmd
	c.started = time.Now()
	c.access = vpnAccess{}
	c.done = done
	c.ready = false
	c.retry = time.Time{}
	c.attempted = true
	c.monitor, _ = process.NewProcess(int32(cmd.Process.Pid))
	c.event("started " + i.Version)
	go func() {
		cmd.Wait()
		reapGroup(cmd)
		spec.gostObserver.close()
		if spec.cleanup != nil {
			spec.cleanup()
		}
		m.dropMitaFiles(i)
		close(done)
	}()
	waitSOCKS := i.Kind == VPN || i.Kind == "gost" && m.IsProxy(i)
	if i.Kind != SingBox && i.Kind != MieruServer && !waitSOCKS && spec.gostObserver == nil {
		return nil, nil
	}
	return func() error {
		failed := errors.New(i.Kind + " startup failed or local API unavailable")
		for deadline := time.Now().Add(4 * time.Second); time.Now().Before(deadline); time.Sleep(40 * time.Millisecond) {
			select {
			case <-done:
				return failed
			default:
			}
			if i.Kind == SingBox && singReady(i) || i.Kind == MieruServer && m.mieruReady(i.Name) || waitSOCKS && probe(i) || spec.gostObserver.ready(dir, i) {
				return nil
			}
		}
		return failed
	}, nil
}

// After the fast budget a core is still retried: what it waited for may come back.
const maxStartFailures, slowRetry = 7, 10 * time.Minute

func (c *child) failed(reason string) {
	c.attempted = true
	c.ready = false
	if c.failures+1 < maxStartFailures {
		c.failures++
		c.retry = time.Now().Add(time.Second << c.failures)
		c.event(reason)
		return
	}
	reason += "; trying again every 10 minutes"
	if c.failures == maxStartFailures {
		// a slow retry replaces the report of the one before, so older events stay
		for n := len(c.events) - 1; n >= 0; n-- {
			if strings.HasSuffix(c.events[n], " "+reason) {
				c.events = c.events[:n]
				break
			}
		}
	}
	c.failures = maxStartFailures
	c.retry = time.Now().Add(slowRetry)
	c.event(reason)
}
func (m *Manager) Tick() {
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return
	}
	type check struct {
		i     Instance
		cmd   *exec.Cmd
		relay bool
	}
	var checks []check
	var due []string
	for name, i := range m.instances {
		if i.Kind == "gost" && m.gostTunnelBlocked(i) {
			continue
		}
		c := m.jobs[name]
		if !i.Enabled || m.paused(i.Kind) {
			continue
		}
		if c.alive() {
			for anti, d := range c.exits {
				if d.pending == nil && time.Now().After(d.until) && !m.dynamicInUse(i, anti) {
					d.stop()
					delete(c.exits, anti)
				}
			}
			if time.Since(c.started) > time.Minute {
				c.failures = 0
			}
			if drivers[i.Kind].Proxy(i) || drivers[i.Kind].Ready != nil || hostVPN(i.Kind) || i.Kind == MieruServer {
				checks = append(checks, check{i, c.cmd, c.vpnGateDue(i)})
			}
			continue
		}
		if c.cmd != nil {
			c.stopExits()
			code := c.cmd.ProcessState.ExitCode()
			c.cmd = nil
			c.failed(fmt.Sprintf("exited unexpectedly (code %d)", code))
			continue
		}
		if c.due(i) {
			due = append(due, name)
		}
	}
	m.mu.Unlock()
	var wg sync.WaitGroup
	for _, t := range checks {
		wg.Go(func() {
			var ok bool
			if t.i.Kind == MieruServer {
				ok = m.mieruReady(t.i.Name)
			} else if hostVPN(t.i.Kind) {
				ok = hostVPNReady(t.i, filepath.Join(m.root, "data", t.i.Name))
			} else if ready := drivers[t.i.Kind].Ready; ready != nil {
				ok = ready(t.i)
			} else {
				ok = probe(t.i)
			}
			answers := t.relay && ok && vpnGateAnswers(t.i)
			m.mu.Lock()
			defer m.mu.Unlock()
			if c := m.jobs[t.i.Name]; c != nil && c.cmd == t.cmd && c.alive() {
				if c.ready != ok {
					c.event(fmt.Sprintf("listener ready: %t", ok))
				}
				c.ready = ok
				if t.relay {
					c.vpnGateChecked(answers)
				}
			}
		})
	}
	// one after the other: a small server must not start all of them at once
	for _, name := range due {
		m.startDue(name)
	}
	wg.Wait()
}

func (c *child) due(i Instance) bool {
	return !c.attempted || i.AutoRestart && !time.Now().Before(c.retry)
}

func (m *Manager) startDue(name string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	i, c := m.instances[name], m.jobs[name]
	// another pass or an administrator may have been faster
	if m.closed || c == nil || c.cmd != nil || !i.Enabled || m.paused(i.Kind) || !c.due(i) || i.Kind == "gost" && m.gostTunnelBlocked(i) {
		return
	}
	failures, current := c.failures, true
	e := m.validate(i)
	if e == nil {
		var wait func() error
		if wait, e = m.launch(i, c); e == nil {
			e, current = m.settle(i, c, wait)
		}
	}
	if e != nil && current {
		c.failures = failures
		c.failed("start failed: " + e.Error())
	}
}
func (m *Manager) Close() {
	defer m.closeWorkspaces()
	for _, s := range []*providerSignIn{&m.nordLogin, &m.surfLogin, &m.protonLogin, &m.windLogin, &m.firefox} {
		defer func() { s.Lock(); defer s.Unlock(); s.clear() }()
	}
	m.mu.Lock()
	// a sync may hold a session whose old token is spent: cut it short and let it save
	for wait := 0; len(m.syncing) > 0 && wait < 100; wait++ {
		for _, cancel := range m.syncing {
			cancel()
		}
		m.mu.Unlock()
		time.Sleep(50 * time.Millisecond)
		m.mu.Lock()
	}
	connections := m.connections
	m.closed = true
	for _, r := range m.vpnRoutes {
		r.cancel()
		r.Close()
	}
	var wg sync.WaitGroup
	for _, c := range m.jobs {
		wg.Go(c.stop)
	}
	wg.Wait()
	m.mu.Unlock()
	for _, r := range m.vpnRoutes {
		r.wg.Wait()
	}
	if connections != nil {
		connections.Close()
	}
}
func (m *Manager) Snapshot() Snapshot {
	m.mu.Lock()
	defer m.mu.Unlock()
	s := Snapshot{Maintenance: maps.Clone(m.maintenance), OS: runtime.GOOS, Arch: runtime.GOARCH, Cores: []Catalog{}, Instances: []State{}}
	for _, d := range drivers {
		k := Catalog{HasReadiness: d.Ready != nil || hostVPN(d.Kind) || d.Kind == MieruServer, Kind: d.Kind, Title: d.Title, Notice: d.Notice, Fields: d.Fields, Versions: []string{}, Installed: []string{}, Network: d.Network != nil}
		for _, r := range d.Releases {
			if hostVPN(d.Kind) {
				if runtime.GOOS == "linux" {
					k.Versions = append(k.Versions, r.Version)
					if hostVPNInstalled(d.Kind) == nil {
						k.Installed = append(k.Installed, r.Version)
					}
				}
				continue
			}
			k.Versions = append(k.Versions, r.Version)
			if _, e := os.Stat(filepath.Join(m.bin(d.Kind, r.Version), "manifest.json")); (d.Kind == "tor" && installedTor() == nil) || (d.Kind != "tor" && e == nil) {
				k.Installed = append(k.Installed, r.Version)
			}
		}
		if d.Kind == "telemt" {
			k.ActiveVersion = m.telegramVersion()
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
		var expires int64
		var usage *FirefoxUsage
		if i.Kind == "firefox" {
			expires, usage = m.firefoxStatus(i)
		}
		dynamic := dynamicSupported(i)
		count, updated := planMetadata(i)
		original := i
		i.Options = opts
		st := State{PlanServers: count, PlanUpdated: updated, DynamicVPN: dynamic, Instance: i, FirefoxExpires: expires, FirefoxUsage: usage, Events: slices.Clone(c.events), Proxy: m.IsProxy(i), Running: c.alive()}
		m.syncState(original, &st)
		if c.checkpointFailed.Load() {
			st.Events = append(st.Events, "Provider session could not be saved. Check storage and reauthorize if needed.")
		}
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
