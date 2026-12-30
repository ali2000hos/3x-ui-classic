package coremgr

import (
	"bytes"
	"context"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"slices"
	"sync"
	"testing"
	"time"
)

func connectionFixture(t *testing.T) (*Manager, ConnectionConfig) {
	t.Helper()
	root := t.TempDir()
	m, err := New(root)
	if err != nil {
		t.Fatal(err)
	}
	for i, n := range []string{"main", "backup", "slow"} {
		m.instances[n] = Instance{Name: n, Kind: "tor", Version: "system", Port: 11001 + i}
		m.jobs[n] = &child{}
	}
	l := connectionListener(t)
	port := l.Addr().(*net.TCPAddr).Port
	l.Close()
	return m, ConnectionConfig{Enabled: true, Port: port, Interval: 60, Candidates: []string{"main", "backup", "slow"}, Preferred: "main"}
}

func connectionListener(t *testing.T) net.Listener {
	t.Helper()
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	return l
}

func TestConnectionPersistenceAndConflict(t *testing.T) {
	m, cfg := connectionFixture(t)
	c, err := NewConnectionManager(m, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if c.Snapshot().Config.Enabled {
		t.Fatal("enabled on legacy install")
	}
	if _, err := os.Stat(c.path()); !os.IsNotExist(err) {
		t.Fatal("unexpected file")
	}
	for _, bad := range []ConnectionConfig{
		{Enabled: true, Port: cfg.Port, Preferred: "main", Candidates: []string{"main", "main"}},
		{Enabled: true, Port: cfg.Port, Preferred: "missing", Candidates: []string{"missing"}},
		{Enabled: true, Port: cfg.Port, Preferred: "main", Candidates: []string{"main"}, Auto: true},
		{Enabled: true, Port: cfg.Port, Preferred: "main", Candidates: []string{"main"}, Interval: 1},
		{Enabled: true, Port: 11001, Preferred: "main", Candidates: []string{"main"}},
	} {
		if c.Configure(bad) == nil {
			t.Fatalf("accepted %+v", bad)
		}
	}
	if err = c.Configure(cfg); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(c.path())
	if err != nil || fi.Mode().Perm() != 0600 {
		t.Fatalf("unsafe state file %v, %v", fi, err)
	}
	if err = m.persist(m.instances["main"], true); err == nil {
		t.Fatal("deleted active candidate")
	}
	if err = m.persist(Instance{Name: "other", Port: cfg.Port}, false); err == nil {
		t.Fatal("reused listener port")
	}
	busy := connectionListener(t)
	other := cfg
	other.Port = busy.Addr().(*net.TCPAddr).Port
	if c.Configure(other) == nil || !reflect.DeepEqual(c.Snapshot().Config, cfg) {
		t.Fatal("bind failure changed state")
	}
	c.Close()
	if c.Configure(cfg) == nil {
		t.Fatal("closed controller accepted writes")
	}
	saved, err := NewConnectionManager(m, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer saved.Close()
	read := saved.Snapshot()
	if !reflect.DeepEqual(cfg, read.Config) || read.Active != "main" {
		t.Fatal(read)
	}
	read.Config.Candidates[0] = "tamper"
	if saved.Snapshot().Config.Candidates[0] != "main" {
		t.Fatal("snapshot exposed shared slice")
	}
	saved.Close()
	if err := os.WriteFile(filepath.Join(m.root, "connection.json"), []byte("{"), 0600); err != nil {
		t.Fatal(err)
	}
	restored, err := NewConnectionManager(m, nil)
	if err == nil || restored == nil || restored.Snapshot().Error == "" || restored.Snapshot().Config.Enabled {
		t.Fatal("bad settings not reported")
	}
	defer restored.Close()
	if err := restored.Configure(cfg); err != nil || restored.Snapshot().Error != "" {
		t.Fatal("could not recover", err)
	}
}

func TestConnectionFailoverRecovery(t *testing.T) {
	m, cfg := connectionFixture(t)
	cfg.Auto, cfg.Monitor, cfg.Notify = true, true, true
	var changes []string
	c := &ConnectionManager{m: m, state: ConnectionSnapshot{Config: cfg, Active: "main", Stats: []ConnectionStats{{Name: "main"}, {Name: "backup"}, {Name: "slow"}}},
		notify: func(from, to, reason string) { changes = append(changes, from+" "+to+" "+reason) }}
	now := time.Unix(100000, 0)
	c.lastChange = now
	round := func(a, b, d bool, expected string) {
		now = now.Add(time.Minute)
		send := c.recordLocked([]ConnectionStats{
			{Healthy: a, LatencyMS: 55, SpeedBPS: 100000},
			{Healthy: b, LatencyMS: 140, SpeedBPS: 200000},
			{Healthy: d, LatencyMS: 1200, SpeedBPS: 20000},
		}, now)
		if send != nil {
			send()
		}
		if c.state.Active != expected {
			t.Fatalf("active %s want %s", c.state.Active, expected)
		}
	}
	round(false, true, true, "main")
	round(true, true, true, "main")
	round(false, true, true, "main")
	round(false, true, true, "backup")
	if c.state.Stats[0].SuccessRate != 25 || c.state.Stats[1].Score <= c.state.Stats[2].Score {
		t.Fatal(c.state.Stats)
	}
	round(true, true, true, "backup")
	round(true, true, true, "backup")
	round(false, true, true, "backup")
	round(true, true, true, "backup")
	round(true, true, true, "backup")
	round(true, true, true, "main")
	for range 30 {
		round(false, false, false, "main")
	}
	if len(c.state.Stats[0].History) != 24 || c.state.Stats[0].SuccessRate != 0 {
		t.Fatal(c.state.Stats)
	}
	c.state.Config.Auto = false
	round(false, true, true, "main")
	round(false, true, true, "main")
	if !slices.Equal(changes, []string{"main backup failover", "backup main failback"}) {
		t.Fatal(changes)
	}
}

type transferStub func(*http.Request) (*http.Response, error)

func (f transferStub) RoundTrip(req *http.Request) (*http.Response, error) { return f(req) }

func TestConnectionTransferBounds(t *testing.T) {
	for _, tc := range []struct {
		code, length int
		ok           bool
	}{
		{200, connectionSampleSize, true},
		{200, connectionSampleSize - 1, false},
		{200, connectionSampleSize + 1, false},
		{302, connectionSampleSize, false},
		{503, connectionSampleSize, false},
	} {
		body := bytes.NewReader(make([]byte, tc.length))
		count := 0
		sample := measureTransfer(t.Context(), transferStub(func(req *http.Request) (*http.Response, error) {
			count++
			if req.URL.String() != connectionSampleURL || req.Method != "GET" {
				t.Fatal("unexpected probe")
			}
			return &http.Response{StatusCode: tc.code, ContentLength: int64(tc.length), Body: io.NopCloser(body), Header: http.Header{"Location": {"https://example.invalid"}}}, nil
		}))
		if count != 1 || sample.Healthy != tc.ok || tc.length-body.Len() > connectionSampleSize || (tc.ok && (sample.SpeedBPS <= 0 || sample.Bytes != connectionSampleSize)) {
			t.Fatal(tc, sample, count)
		}
	}
}

func TestConnectionMonitorCancellation(t *testing.T) {
	m, cfg := connectionFixture(t)
	c, err := NewConnectionManager(m, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	m.jobs["main"] = &child{cmd: &exec.Cmd{}, done: make(chan struct{})}
	started := make(chan string, 2)
	stopped := make(chan struct{}, 2)
	c.measure = func(ctx context.Context, address string) ConnectionStats {
		started <- address
		<-ctx.Done()
		stopped <- struct{}{}
		return ConnectionStats{Healthy: true}
	}
	cfg.Monitor = true
	if err = c.Configure(cfg); err != nil {
		t.Fatal(err)
	}
	select {
	case target := <-started:
		if target != addr(m.instances["main"]) {
			t.Fatal(target)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("monitor didn't start")
	}
	// Saving settings in the middle of the check cancels it, and does not
	// grant another traffic budget or publish the stale result.
	for range 4 {
		if err = c.Configure(cfg); err != nil {
			t.Fatal(err)
		}
	}
	select {
	case <-stopped:
	case <-time.After(3 * time.Second):
		t.Fatal("probe not cancelled")
	}
	c.Close()
	if len(started) != 0 || len(c.Snapshot().Stats[0].History) != 0 {
		t.Fatal("extra sample or stale result")
	}
}

func TestConnectionConcurrentClose(t *testing.T) {
	m, cfg := connectionFixture(t)
	c, err := NewConnectionManager(m, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if err = c.Configure(cfg); err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for range 4 {
		wg.Go(func() {
			for range 10 {
				_ = c.Configure(cfg)
				_ = c.Snapshot()
			}
		})
	}
	wg.Go(c.Close)
	wg.Wait()
}

// A loopback SOCKS responder identifies which managed client received the
// stream. It never opens a connection to the requested destination.
func connectionResponder(t *testing.T, id byte) int {
	t.Helper()
	l := connectionListener(t)
	var wg sync.WaitGroup
	wg.Go(func() {
		for {
			conn, err := l.Accept()
			if err != nil {
				return
			}
			wg.Go(func() {
				defer conn.Close()
				conn.SetDeadline(time.Now().Add(5 * time.Second))
				var greeting [3]byte
				if _, err := io.ReadFull(conn, greeting[:]); err != nil || greeting != [3]byte{5, 1, 0} {
					return
				}
				conn.Write([]byte{5, 0})
				var req [10]byte
				if _, err := io.ReadFull(conn, req[:]); err != nil || req != [10]byte{5, 1, 0, 1, 192, 0, 2, 1, 0, 80} {
					return
				}
				conn.Write([]byte{5, 0, 0, 1, 127, 0, 0, 1, 0, 1, id})
				io.Copy(conn, conn)
			})
		}
	})
	t.Cleanup(func() { l.Close(); wg.Wait() })
	return l.Addr().(*net.TCPAddr).Port
}

func TestConnectionRelayPinsStreamsAndCloses(t *testing.T) {
	m, cfg := connectionFixture(t)
	for k, n := range []string{"main", "backup"} {
		i := m.instances[n]
		i.Port = connectionResponder(t, byte(k))
		m.instances[n] = i
		m.jobs[n] = &child{cmd: &exec.Cmd{}, done: make(chan struct{})}
	}
	c, err := NewConnectionManager(m, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if err = c.Configure(cfg); err != nil {
		t.Fatal(err)
	}
	open := func(cmd, expected byte) net.Conn {
		t.Helper()
		conn, err := net.DialTimeout("tcp", addr(Instance{Port: cfg.Port}), time.Second)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { conn.Close() })
		conn.SetDeadline(time.Now().Add(3 * time.Second))
		_, err = conn.Write([]byte{5, 1, 0, 5, cmd, 0, 1, 192, 0, 2, 1, 0, 80})
		if err != nil {
			t.Fatal(err)
		}
		response := make([]byte, 12)
		if _, err = io.ReadFull(conn, response); err != nil || response[1] != 0 || response[3] != expected {
			t.Fatal(response, err)
		}
		return conn
	}
	open(3, 7).Close() // No UDP association.
	first := open(1, 0)
	var id [1]byte
	if _, err := io.ReadFull(first, id[:]); err != nil || id[0] != 0 {
		t.Fatal(id, err)
	}
	cfg.Preferred = "backup"
	if err := c.Configure(cfg); err != nil {
		t.Fatal(err)
	}
	next := open(1, 0)
	if _, err := io.ReadFull(next, id[:]); err != nil || id[0] != 1 {
		t.Fatal(id, err)
	}
	if _, err := first.Write([]byte{42}); err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadFull(first, id[:]); err != nil || id[0] != 42 {
		t.Fatal("old connection interrupted", id, err)
	}
	cfg.Enabled = false
	if err := c.Configure(cfg); err != nil {
		t.Fatal(err)
	}
	for _, conn := range []net.Conn{first, next} {
		if _, err := conn.Read(id[:]); err == nil || os.IsTimeout(err) {
			t.Fatal("stable listener did not clean up", err)
		}
	}
}

func TestManagerCloseStopsConnections(t *testing.T) {
	m, cfg := connectionFixture(t)
	c, err := NewConnectionManager(m, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err = c.Configure(cfg); err != nil {
		t.Fatal(err)
	}
	m.Close()
	if err := c.Configure(cfg); err == nil {
		t.Fatal("configured a closed manager")
	}
	l, err := net.Listen("tcp4", addr(Instance{Port: cfg.Port}))
	if err != nil {
		t.Fatal("listener survived shutdown", err)
	}
	l.Close()
}

func TestConnectionStartupBusyDraft(t *testing.T) {
	m, cfg := connectionFixture(t)
	busy := connectionListener(t)
	cfg.Port = busy.Addr().(*net.TCPAddr).Port
	cfg.Monitor, cfg.Auto, cfg.Notify = true, true, true
	c, err := NewConnectionManager(m, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err = c.save(cfg); err != nil {
		t.Fatal(err)
	}
	c.Close()
	c, err = NewConnectionManager(m, nil)
	if c == nil || err == nil {
		t.Fatal("expected recoverable bind failure")
	}
	defer c.Close()
	s := c.Snapshot()
	draft := cfg
	draft.Enabled = false
	if !reflect.DeepEqual(s.Config, draft) || s.Error == "" || s.Active != "" || c.listener != nil || c.stopMonitor != nil {
		t.Fatalf("bad recovery state: %+v", s)
	}
	busy.Close()
	c.Close()
	restored, err := NewConnectionManager(m, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer restored.Close()
	if !reflect.DeepEqual(restored.Snapshot().Config, cfg) {
		t.Fatal("saved settings overwritten after failed bind")
	}
}

func TestConnectionStaleGeneration(t *testing.T) {
	m, cfg := connectionFixture(t)
	cfg.Auto, cfg.Monitor = true, true
	c := &ConnectionManager{m: m, state: ConnectionSnapshot{Config: cfg, Active: "backup", Stats: []ConnectionStats{{Name: "main"}, {Name: "backup"}, {Name: "slow"}}}}
	m.connections = c
	restart := func() chan struct{} {
		done := make(chan struct{})
		m.jobs["main"] = &child{cmd: &exec.Cmd{}, done: done}
		return done
	}
	now := time.Now()
	pass := func(gen chan struct{}) {
		now = now.Add(time.Minute)
		c.recordLocked([]ConnectionStats{{Healthy: true, generation: gen}, {Healthy: true}, {}}, now)
	}
	first := restart()
	pass(first)
	pass(first)
	second := restart()
	pass(first) // In-flight result from before the restart, same SOCKS port.
	if c.state.Active != "backup" || c.state.Stats[0].Checked != 0 || len(c.state.Stats[0].History) != 2 {
		t.Fatal("accepted stale success")
	}
	pass(second)
	pass(second)
	third := restart()
	pass(third) // New generation between two rounds.
	pass(third)
	if c.state.Active != "backup" {
		t.Fatal("carried recovery streak into a new process")
	}
	pass(third)
	if c.state.Active != "main" {
		t.Fatal("new process did not recover")
	}
}

func TestConnectionHandshakeDeadline(t *testing.T) {
	for _, stall := range []string{"request", "reply"} {
		t.Run(stall, func(t *testing.T) {
			l := connectionListener(t)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			client, server := net.Pipe()
			defer client.Close()
			client.SetDeadline(time.Now().Add(3 * time.Second))
			done := make(chan struct{})
			go func() {
				defer close(done)
				defer server.Close()
				relaySOCKS(ctx, server, l.Addr().String(), 300*time.Millisecond)
			}()
			if _, err := client.Write([]byte{5, 1, 0}); err != nil {
				t.Fatal(err)
			}
			l.(*net.TCPListener).SetDeadline(time.Now().Add(2 * time.Second))
			upstream, err := l.Accept()
			if err != nil {
				t.Fatal(err)
			}
			defer upstream.Close()
			upstream.SetDeadline(time.Now().Add(2 * time.Second))
			var b [32]byte
			if _, err = io.ReadFull(upstream, b[:3]); err != nil {
				t.Fatal(err)
			}
			if _, err = upstream.Write([]byte{5, 0}); err != nil {
				t.Fatal(err)
			}
			if _, err = io.ReadFull(client, b[:2]); err != nil {
				t.Fatal(err)
			}
			if stall == "request" {
				// A partial domain name is still part of the handshake.
				if _, err = client.Write([]byte{5, 1, 0, 3, 4, 'a'}); err != nil {
					t.Fatal(err)
				}
			} else {
				req := []byte{5, 1, 0, 3, 4, 't', 'e', 's', 't', 0, 80}
				if _, err = client.Write(req); err != nil {
					t.Fatal(err)
				}
				if _, err = io.ReadFull(upstream, b[:len(req)]); err != nil || !bytes.Equal(b[:len(req)], req) {
					t.Fatal("request altered", err)
				}
				if _, err = upstream.Write([]byte{5, 0, 0, 4, 0, 0}); err != nil {
					t.Fatal(err)
				}
			}
			select {
			case <-done:
			case <-time.After(1500 * time.Millisecond):
				t.Fatal("incomplete handshake escaped deadline")
			}
		})
	}
}
