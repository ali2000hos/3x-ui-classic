package service

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/mhsanaei/3x-ui/v2/coremgr"
	"github.com/mhsanaei/3x-ui/v2/database"
	"github.com/mhsanaei/3x-ui/v2/database/model"
	"github.com/mhsanaei/3x-ui/v2/xray"
)

type singArchive struct{}

func (singArchive) RoundTrip(req *http.Request) (*http.Response, error) {
	key := "SB_RELEASE"
	if strings.Contains(req.URL.Path, "1.14.11") {
		key = "SB_PREVIOUS"
	}
	f, e := os.Open(os.Getenv(key))
	if e != nil {
		return nil, e
	}
	return &http.Response{StatusCode: 200, Body: f}, nil
}

func TestSingTotals(t *testing.T) {
	CollectSing()
	s := singSample{SingFlow: SingFlow{Email: "one"}, tag: "test"}
	s.record(1, 4, 8, 2)
	s.record(1, 4, 8, 1)
	s.record(1, 6, 9, 0)
	s.record(2, 1, 1, 1)
	rows, totals := CollectSing()
	if len(rows) != 1 || len(totals) != 1 || totals[0].Up != 7 || rows[0].Down != 10 || rows[0].Up != 7 {
		t.Fatal("incorrect cumulative delta")
	}
	if r, tags := CollectSing(); len(r)+len(tags) != 0 {
		t.Fatal("double charge")
	}
}

// The accounting of every core waits for CollectSing.
func TestSingSlowProcesses(t *testing.T) {
	CollectSing()
	asked, release := make(chan bool, 32), make(chan bool)
	stalled := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { asked <- true; <-release }))
	defer stalled.Close()
	defer close(release)
	healthy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		io.WriteString(w, `{"uploadTotal":3,"downloadTotal":4,"connections":[]}`)
	}))
	defer healthy.Close()
	port := func(s *httptest.Server) int { return s.Listener.Addr().(*net.TCPAddr).Port }
	state := map[int]*singSample{100: {port: port(healthy), tag: "healthy"}}
	for id := range 10 {
		state[id+1] = &singSample{port: port(stalled), tag: "stalled"}
	}
	singRuntime.Lock()
	prior := singRuntime.state
	singRuntime.state = state
	singRuntime.Unlock()
	defer func() { singRuntime.Lock(); singRuntime.state = prior; singRuntime.Unlock() }()
	done := make(chan bool)
	start := time.Now()
	go func() { sampleSing(func(string) int64 { return 1 }, 0); close(done) }()
	<-asked
	asking := time.Now()
	CollectSing()
	if waited := time.Since(asking); waited > 500*time.Millisecond {
		t.Fatal("accounting waited for a stalled process", waited)
	}
	<-done
	if _, totals := CollectSing(); len(totals) != 1 || totals[0].Tag != "healthy" || totals[0].Up != 3 || time.Since(start) > 5*time.Second {
		t.Fatal("a healthy process was not read in one pass", totals, time.Since(start))
	}
	// an answer from a process that was replaced meanwhile belongs to neither
	calls := int64(0)
	state[100].Up = 0
	sampleSing(func(string) int64 { calls++; return calls }, 100)
	if _, totals := CollectSing(); len(totals) != 0 {
		t.Fatal("counted a replaced process")
	}
}

func TestSingServiceLive(t *testing.T) {
	if os.Getenv("SB_RELEASE") == "" {
		t.Skip("set SB_RELEASE to the official archive")
	}
	trustServiceDB(t)
	m, e := coremgr.New(t.TempDir())
	if e != nil {
		t.Fatal(e)
	}
	defer m.Close()
	prior := activeCores.Swap(&coreRuntime{manager: m})
	defer activeCores.Store(prior)
	defer CollectSing()
	if e = m.Install(context.Background(), coremgr.SingBox, "1.14.12", &http.Client{Transport: singArchive{}}, false); e != nil {
		t.Fatal(e)
	}
	in, users := singFixture(t, "mixed", map[string]any{}, singAllowPrivate)
	in.Settings = strings.Replace(in.Settings, "{", `{"version":"1.14.12",`, 1)
	in.Protocol = model.SingBox
	in.Enable = true
	in.UserId = 1
	in.StreamSettings = "{}"
	in.Sniffing = "{}"
	svc := InboundService{}
	if _, restart, e := svc.AddInbound(in); e != nil || restart {
		t.Fatal("add", e, restart)
	}
	name := coremgr.SingName(in.Id)
	epoch := m.SingEpoch(name)
	if epoch == 0 {
		t.Fatal("not started")
	}
	ReconcileSing()
	if m.SingEpoch(name) != epoch {
		t.Fatal("no-op restarted core")
	}
	if _, err := SingCommand(2, CoreCommand{Action: "disconnect", Confirm: true, Email: users[0].Email, Inbound: *in}); err == nil {
		t.Fatal("owner bypass")
	}
	data := strings.Repeat("x", 8192)
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, data) }))
	defer up.Close()
	proxy := &url.URL{Scheme: "http", Host: "127.0.0.1:19880", User: url.UserPassword(users[0].Email, users[0].Password)}
	client := http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(proxy)}, Timeout: 4 * time.Second}
	resp, e := client.Get(up.URL)
	if e != nil {
		t.Fatal("transfer failed")
	}
	raw, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if string(raw) != data {
		t.Fatal("unexpected response", resp.StatusCode)
	}
	ReconcileSing()
	rows, totals := CollectSing()
	if len(rows) != 1 || len(totals) != 1 || rows[0].Down < 8192 || rows[0].Down != totals[0].Down || len(SingFlows(1)) != 1 || len(SingFlows(2)) != 0 {
		t.Fatal("missing or misattributed bytes")
	}
	if _, e := SingCommand(1, CoreCommand{Action: "disconnect", Confirm: true, Email: users[0].Email, Inbound: *in}); e != nil || m.SingEpoch(name) == epoch {
		t.Fatal("disconnect", e)
	}
	if os.Getenv("SB_PREVIOUS") != "" {
		if e = m.Install(context.Background(), coremgr.SingBox, "1.14.11", &http.Client{Transport: singArchive{}}, false); e != nil {
			t.Fatal(e)
		}
		for _, action := range []string{"switch", "rollback"} {
			if _, e := SingCommand(1, CoreCommand{Action: action, Confirm: true, Instance: coremgr.Instance{Name: name, Version: "1.14.11"}}); e != nil {
				t.Fatal(action, e)
			}
		}
	}
	bad, e := svc.GetInbound(in.Id)
	if e != nil {
		t.Fatal(e)
	}
	occupied, e := net.Listen("tcp4", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	defer occupied.Close()
	bad.Port = occupied.Addr().(*net.TCPAddr).Port
	if _, _, e = svc.UpdateInbound(bad); e == nil {
		t.Fatal("accepted occupied port")
	}
	// checkNewSocket sees the inbound's own port, not the ones its process opens besides
	added := *bad
	added.Port = 19881
	added.Settings = strings.NewReplacer(users[0].Email, "second-"+users[0].Email, "19763", strconv.Itoa(bad.Port)).Replace(bad.Settings)
	if _, _, e = svc.AddInbound(&added); e == nil || !strings.Contains(e.Error(), "API port already occupied") {
		t.Fatal("started without its API port", e)
	}
	var inbounds, stats int64
	database.GetDB().Model(model.Inbound{}).Count(&inbounds)
	database.GetDB().Model(xray.ClientTraffic{}).Count(&stats)
	if inbounds != 1 || stats != 1 || len(m.SingNames()) != 1 {
		t.Fatal("a failed inbound was kept:", inbounds, stats, m.SingNames(), e)
	}
	restored, e := svc.GetInbound(in.Id)
	if e != nil || restored.Port != 19880 || m.SingEpoch(name) == 0 {
		t.Fatal("failed to restore after bind failure", e)
	}
	for _, pair := range []struct {
		key     string
		val     int64
		running bool
	}{{"total", 1, true}, {"up", 2, false}, {"up", 0, true}, {"expiry_time", 1, false}, {"expiry_time", 0, true}} {
		if e := database.GetDB().Model(&xray.ClientTraffic{}).Where("email=?", users[0].Email).Update(pair.key, pair.val).Error; e != nil {
			t.Fatal(e)
		}
		ReconcileSing()
		if (m.SingEpoch(name) != 0) != pair.running {
			t.Fatal(pair)
		}
	}
	var row xray.ClientTraffic
	if err := database.GetDB().Where("email=?", users[0].Email).First(&row).Error; err != nil {
		t.Fatal(err)
	}
	cmd := AccountCommand{Action: "save", Protocols: "sing-box", Name: "managed", Members: []int{row.Id}}
	if _, e := UpdateAccount(1, cmd); e != nil || m.SingEpoch(name) != 0 {
		t.Fatal("account pause", e)
	}
	var policy model.AccountPolicy
	if e := database.GetDB().First(&policy).Error; e != nil {
		t.Fatal(e)
	}
	cmd.ID = policy.ID
	cmd.Enabled = true
	if _, e := UpdateAccount(1, cmd); e != nil || m.SingEpoch(name) == 0 {
		t.Fatal("account resume", e)
	}
	if _, e := svc.DelInboundClient(in.Id, users[0].ID); e != nil || m.SingEpoch(name) != 0 {
		t.Fatal("delete did not revoke", e)
	}
}

// A broken certificate on disk must not stop a process that already serves, unlike a policy reason.
func TestSingKeepsRunning(t *testing.T) {
	if os.Getenv("SB_RELEASE") == "" {
		t.Skip("set SB_RELEASE to the official archive")
	}
	trustServiceDB(t)
	m, e := coremgr.New(t.TempDir())
	if e != nil {
		t.Fatal(e)
	}
	defer m.Close()
	prior := activeCores.Swap(&coreRuntime{manager: m})
	defer activeCores.Store(prior)
	defer CollectSing()
	if e = m.Install(context.Background(), coremgr.SingBox, "1.14.12", &http.Client{Transport: singArchive{}}, false); e != nil {
		t.Fatal(e)
	}
	dir := t.TempDir()
	cert, key, _, goodKey := writeTestPair(t, dir, "example.org")
	in, users := singFixture(t, "anytls", map[string]any{"tls": map[string]any{"enabled": true, "certificate_path": cert, "key_path": key}}, nil)
	in.Settings = strings.Replace(in.Settings, "{", `{"version":"1.14.12",`, 1)
	in.Protocol, in.Enable, in.UserId, in.StreamSettings, in.Sniffing = model.SingBox, true, 1, "{}", "{}"
	if _, _, e = (&InboundService{}).AddInbound(in); e != nil {
		t.Fatal(e)
	}
	name := coremgr.SingName(in.Id)
	epoch := m.SingEpoch(name)
	_, _, _, otherKey := writeTestPair(t, t.TempDir(), "example.org")
	swap := func(pem string) {
		if e := os.WriteFile(key, []byte(pem), 0600); e != nil {
			t.Fatal(e)
		}
		ReconcileSing()
	}
	update := func(row any, where string, id any, field string, value any) {
		if e := database.GetDB().Model(row).Where(where, id).Update(field, value).Error; e != nil {
			t.Fatal(e)
		}
		ReconcileSing()
	}
	swap(otherKey)
	if epoch == 0 || m.SingEpoch(name) != epoch {
		t.Fatal("certificate problem stopped a running process")
	}
	if singRuntime.failed[in.Id] == "" {
		t.Fatal("problem not reported")
	}
	swap(goodKey)
	if m.SingEpoch(name) != epoch || singRuntime.failed[in.Id] != "" {
		t.Fatal("recovery restarted the process")
	}
	swap(otherKey)
	update(&xray.ClientTraffic{}, "email=?", users[0].Email, "enable", false)
	if m.SingEpoch(name) != 0 {
		t.Fatal("disabled user kept running")
	}
	swap(goodKey)
	update(&xray.ClientTraffic{}, "email=?", users[0].Email, "enable", true)
	if m.SingEpoch(name) == 0 {
		t.Fatal("not restarted")
	}
	swap(otherKey)
	update(&model.Inbound{}, "id=?", in.Id, "settings", strings.Replace(in.Settings, users[0].Password, users[0].Password+"-new", 1))
	if m.SingEpoch(name) != 0 {
		t.Fatal("old password kept running after a change")
	}
}

func TestSingActivityOwner(t *testing.T) {
	s := &singSample{owner: 5, observed: time.Now(), connections: []singConnection{{ID: "test", Rule: "final", Upload: 12, Metadata: singPeer{Host: "test.example"}}}}
	s.Inbound = 10
	singRuntime.Lock()
	prior := singRuntime.state
	singRuntime.state = map[int]*singSample{10: s}
	singRuntime.Unlock()
	defer func() { singRuntime.Lock(); singRuntime.state = prior; singRuntime.Unlock() }()
	var report activityReport
	report.AddSingFlows(4)
	if len(report.Rows) != 0 {
		t.Fatal("foreign flow")
	}
	report.AddSingFlows(5)
	if len(report.Rows) != 1 || report.Rows[0].Count != 0 || report.Rows[0].Flow.Metadata.Host != "test.example" || report.Rows[0].Up != 12 {
		t.Fatal("flow accounting")
	}
	s.observed = time.Now().Add(-time.Minute)
	report.AddSingFlows(5)
	if len(report.Rows) != 1 || len(report.Unavailable) != 1 {
		t.Fatal("stale sample")
	}
}
