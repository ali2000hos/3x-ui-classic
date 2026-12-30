package service

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/mhsanaei/3x-ui/v2/coremgr"
	"github.com/mhsanaei/3x-ui/v2/database"
	"github.com/mhsanaei/3x-ui/v2/database/model"
	"github.com/mhsanaei/3x-ui/v2/logger"
	"github.com/mhsanaei/3x-ui/v2/sidecar"
	"github.com/mhsanaei/3x-ui/v2/tuic"
	"github.com/mhsanaei/3x-ui/v2/web/entity"
	"github.com/mhsanaei/3x-ui/v2/xray"
)

func singPortInUse(port, ignore int) (bool, error) {
	var rows []model.Inbound
	if err := database.GetDB().Select("settings").Where("protocol=? and id<>?", model.SingBox, ignore).Find(&rows).Error; err != nil {
		return false, err
	}
	for _, row := range rows {
		cfg, _, _, e := parseSingSettings(row.Settings)
		if e != nil {
			continue
		}
		extra, _ := SingExtraPorts(row.Settings)
		if cfg.APIPort == port || slices.Contains(strings.Split(extra, ","), strconv.Itoa(port)) {
			return true, nil
		}
	}
	return false, nil
}

func singInstance(in *model.Inbound, users []model.Client, secret string, vpnPort func(string) int) (coremgr.Instance, error) {
	raw, e := singConfig(in, users, secret, vpnPort)
	if e != nil {
		return coremgr.Instance{}, e
	}
	i := singReservation(in)
	i.Enabled = in.Enable
	i.Options["config"] = raw
	return i, nil
}

// singReservation is an inbound without its configuration: the versions and ports it needs.
func singReservation(in *model.Inbound) coremgr.Instance {
	var cfg struct {
		Version, Previous string
		APIPort           int
	}
	_ = json.Unmarshal([]byte(in.Settings), &cfg)
	ports, _ := SingExtraPorts(in.Settings)
	return coremgr.Instance{Kind: coremgr.SingBox, Name: coremgr.SingName(in.Id), Version: cfg.Version, Previous: cfg.Previous, AutoRestart: true, Port: in.Port, Options: map[string]string{"apiPort": strconv.Itoa(cfg.APIPort), "ports": ports}}
}

func checkSingProfileUse(old *model.Inbound) error {
	if old == nil || old.Protocol != model.SingBox || old.Remark == "" {
		return nil
	}
	var remaining int64
	if err := database.GetDB().Model(&model.Inbound{}).Where("remark=? AND id<>? AND user_id=?", old.Remark, old.Id, old.UserId).Count(&remaining).Error; err != nil || remaining > 0 {
		return err
	}
	raw, e := (&SettingService{}).GetSubJsonProfiles()
	if e != nil {
		return e
	}
	profiles, e := entity.ParseSubProfiles(raw)
	if e != nil {
		return e
	}
	var uses []string
	for _, p := range profiles {
		if p.Chain == old.Remark || slices.Contains(p.Inbounds, old.Remark) || p.Weights[old.Remark] != 0 {
			uses = append(uses, p.Name)
		}
	}
	if len(uses) > 0 {
		return fmt.Errorf("update dependent subscription profiles first: %s", strings.Join(uses, ", "))
	}
	return nil
}

func checkSingServer(old, in *model.Inbound) error {
	if old != nil && old.Remark != in.Remark {
		if err := checkSingProfileUse(old); err != nil {
			return err
		}
	}
	m, err := Cores()
	if err != nil {
		return err
	}
	cfg, _, _, err := parseSingSettings(in.Settings)
	if err != nil {
		return err
	}
	candidate := *in
	candidate.Id = 0
	if old != nil {
		candidate.Id = old.Id
	}
	i, err := singInstance(&candidate, cfg.Clients, rand.Text(), previewVPNPort)
	if err != nil {
		return err
	}
	settings := SettingService{}
	panel, _ := settings.GetPort()
	sub, _ := settings.GetSubPort()
	for _, v := range append([]string{strconv.Itoa(i.Port), i.Options["apiPort"]}, strings.Split(i.Options["ports"], ",")...) {
		if v == "" {
			continue
		}
		port, err := strconv.Atoi(v)
		if err != nil || port == panel || port == sub {
			return errors.New("sing-box conflicts with a panel listener")
		}
		used, err := (&InboundService{}).checkPortExist(bindAddr{}, port, candidate.Id, transportTCP|transportUDP)
		if err != nil || used {
			return fmt.Errorf("sing-box port %d already reserved", port)
		}
	}
	return m.CheckSing(i)
}

type SingFlow struct {
	Inbound, Count int
	Email          string
	Up, Down       int64
}
type singSample struct {
	SingFlow
	owner, port int
	secret, tag string
	saved       string // settings of the running process
	epoch       int64
	observed    time.Time
	connections []singConnection
}

// The lock is never held while waiting for a process, the manager or the database:
// the accounting of every core needs it.
var singRuntime = struct {
	sync.Mutex
	state   map[int]*singSample
	clients map[string]*xray.ClientTraffic
	totals  map[string]*xray.Traffic
	failed  map[int]string // guarded by singSync
}{state: map[int]*singSample{}, clients: map[string]*xray.ClientTraffic{}, totals: map[string]*xray.Traffic{}, failed: map[int]string{}}

var singHTTP = &http.Client{Timeout: 1500 * time.Millisecond, Transport: &http.Transport{DisableKeepAlives: true, MaxResponseHeaderBytes: 8192}, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}

// Only the latest sample is kept in memory. Peers never enter history or accounting.
type singPeer struct{ Network, SourceIP, SourcePort, DestinationIP, DestinationPort, Host string }
type singConnection struct {
	ID, Rule         string
	Start            time.Time
	Chains           []string
	Upload, Download int64
	Metadata         singPeer
}

func (s *singSample) closeFlow(id string) error {
	singRuntime.Lock()
	port, secret := s.port, s.secret
	known := slices.ContainsFunc(s.connections, func(v singConnection) bool { return v.ID == id })
	singRuntime.Unlock()
	parsed, err := uuid.Parse(id)
	if err != nil || parsed.String() != id || !known {
		return errors.New("unknown flow")
	}
	req, _ := http.NewRequest("DELETE", "http://127.0.0.1:"+strconv.Itoa(port)+"/connections/"+id, nil)
	req.Header.Set("Authorization", "Bearer "+secret)
	resp, err := singHTTP.Do(req)
	if err != nil {
		return errors.New("flow API unavailable")
	}
	defer resp.Body.Close()
	if resp.StatusCode != 204 {
		return errors.New("flow close rejected")
	}
	singRuntime.Lock()
	defer singRuntime.Unlock()
	s.connections = slices.DeleteFunc(s.connections, func(v singConnection) bool { return v.ID == id })
	s.Count = len(s.connections)
	return nil
}
func (r *activityReport) AddSingFlows(owner int) {
	singRuntime.Lock()
	defer singRuntime.Unlock()
	for _, s := range singRuntime.state {
		if s.owner != owner {
			continue
		}
		if time.Since(s.observed) >= 15*time.Second {
			r.Unavailable = append(r.Unavailable, s.Inbound)
			continue
		}
		for _, v := range s.connections {
			r.Rows = append(r.Rows, activityRow{Inbound: s.Inbound, Protocol: model.SingBox, Flow: &singFlowInfo{v.Metadata, v.Rule, v.Chains, s.observed.UnixMilli()}, Session: tuic.Session{ID: v.ID, Started: v.Start.UnixMilli(), Email: s.Email, Up: v.Upload, Down: v.Download}})
		}
	}
}

type singFlowInfo struct {
	Metadata singPeer
	Rule     string
	Chains   []string
	Sample   int64
}

type singTotals struct {
	UploadTotal, DownloadTotal *int64
	Connections                []singConnection
}

// singPoll is one process to read. totals stays nil when it did not answer.
type singPoll struct {
	s      *singSample
	name   string
	port   int
	secret string
	epoch  int64
	totals *singTotals
}

func (p *singPoll) fetch(ctx context.Context, epoch func(string) int64) {
	if p.epoch = epoch(p.name); p.epoch == 0 || p.port == 0 {
		return
	}
	req, _ := http.NewRequestWithContext(ctx, "GET", "http://127.0.0.1:"+strconv.Itoa(p.port)+"/connections", nil)
	req.Header.Set("Authorization", "Bearer "+p.secret)
	resp, e := singHTTP.Do(req)
	if e != nil {
		return
	}
	defer resp.Body.Close()
	var totals singTotals
	if resp.StatusCode != 200 || json.NewDecoder(io.LimitReader(resp.Body, 8<<20)).Decode(&totals) != nil || totals.UploadTotal == nil || totals.DownloadTotal == nil || epoch(p.name) != p.epoch {
		return
	}
	p.totals = &totals
}

// sampleSing reads the counters of one or all running processes. Calling code holds
// singSync, so that an older answer never follows a newer one.
func sampleSing(epoch func(string) int64, id int) {
	var polls []*singPoll
	singRuntime.Lock()
	for k, s := range singRuntime.state {
		if id == 0 || k == id {
			polls = append(polls, &singPoll{s: s, name: coremgr.SingName(k), port: s.port, secret: s.secret})
		}
	}
	singRuntime.Unlock()
	sidecar.Poll(polls, func(ctx context.Context, p *singPoll) { p.fetch(ctx, epoch) })
	singRuntime.Lock()
	defer singRuntime.Unlock()
	for _, p := range polls {
		p.s.observed, p.s.connections = time.Time{}, nil
		if t := p.totals; t != nil {
			p.s.connections = t.Connections
			p.s.record(p.epoch, *t.UploadTotal, *t.DownloadTotal, len(t.Connections))
		}
	}
}
func (s *singSample) record(epoch, up, down int64, count int) {
	if epoch != s.epoch {
		s.epoch = epoch
		s.Up = 0
		s.Down = 0
	}
	if up < s.Up || down < s.Down {
		return
	}
	u, d := up-s.Up, down-s.Down
	s.Up, s.Down, s.Count, s.observed = up, down, count, time.Now()
	if u == 0 && d == 0 {
		return
	}
	if s.Email != "" {
		row := singRuntime.clients[s.Email]
		if row == nil {
			row = &xray.ClientTraffic{Email: s.Email}
			singRuntime.clients[s.Email] = row
		}
		row.Up += u
		row.Down += d
	}
	t := singRuntime.totals[s.tag]
	if t == nil {
		t = &xray.Traffic{IsInbound: true, Tag: s.tag}
		singRuntime.totals[s.tag] = t
	}
	t.Up += u
	t.Down += d
}

func CollectSing() ([]*xray.ClientTraffic, []*xray.Traffic) {
	singRuntime.Lock()
	defer singRuntime.Unlock()
	var users []*xray.ClientTraffic
	var totals []*xray.Traffic
	for _, row := range singRuntime.clients {
		users = append(users, row)
	}
	for _, row := range singRuntime.totals {
		totals = append(totals, row)
	}
	clear(singRuntime.clients)
	clear(singRuntime.totals)
	return users, totals
}
func SingFlows(owner int) []SingFlow {
	singRuntime.Lock()
	defer singRuntime.Unlock()
	out := []SingFlow{}
	for _, s := range singRuntime.state {
		if s.owner == owner && time.Since(s.observed) < 15*time.Second {
			out = append(out, s.SingFlow)
		}
	}
	return out
}
func ReconcileSing() { _ = syncSing(0, false) }

var singSync sync.Mutex

// The reconcile job repeats every few seconds, so a lasting problem is logged once.
func logSing(id int, err error) {
	if err == nil {
		delete(singRuntime.failed, id)
	} else if singRuntime.failed[id] != err.Error() {
		singRuntime.failed[id] = err.Error()
		logger.Warningf("sing-box inbound %d: %v", id, err)
	}
}

func syncSing(id int, force bool) error {
	singSync.Lock()
	defer singSync.Unlock()
	m, e := Cores()
	if e != nil {
		return e
	}
	var rows []model.Inbound
	q := database.GetDB().Preload("ClientStats").Where("protocol=?", model.SingBox)
	if id != 0 {
		q = q.Where("id=?", id)
	}
	if e = q.Find(&rows).Error; e != nil {
		return e
	}
	sampleSing(m.SingEpoch, id)
	keep := map[string]bool{}
	var result error
	for _, in := range rows {
		name := coremgr.SingName(in.Id)
		keep[name] = true
		cfg, _, typ, err := parseSingSettings(in.Settings)
		singRuntime.Lock()
		s := singRuntime.state[in.Id]
		if s == nil {
			s = &singSample{secret: rand.Text()}
			s.Inbound = in.Id
			singRuntime.state[in.Id] = s
		}
		allowed := err == nil && singAllowed(&in, cfg.Clients, typ)
		singRuntime.Unlock()
		hold := func() {
			m.HoldSing(singReservation(&in))
			singRuntime.Lock()
			delete(singRuntime.state, in.Id)
			singRuntime.Unlock()
		}
		if !allowed {
			hold()
			continue
		}
		email := ""
		if len(cfg.Clients) == 1 {
			email = cfg.Clients[0].Email
		}
		i, err := singInstance(&in, cfg.Clients, s.secret, inboundVPNPort)
		saved := fmt.Sprintf("%q %q %d %q %q", in.Settings, in.Listen, in.Port, in.Tag, in.VPNProfile)
		if err != nil {
			logSing(in.Id, err)
			// A passing certificate or Tor problem must not stop a process that already runs these settings.
			if !force && s.saved == saved && m.SingEpoch(name) != 0 {
				continue
			}
			hold()
			result = err
			continue
		}
		singRuntime.Lock()
		s.port, s.owner, s.Email, s.tag = cfg.APIPort, in.UserId, email, in.Tag
		singRuntime.Unlock()
		s.saved = ""
		if err = m.SyncSing(i, force); err != nil {
			result = err
		} else {
			s.saved = saved
		}
		logSing(in.Id, err)
		epoch := m.SingEpoch(name)
		singRuntime.Lock()
		if epoch != s.epoch {
			s.observed = time.Time{}
		}
		singRuntime.Unlock()
	}
	for _, name := range m.SingNames() {
		if !keep[name] && (id == 0 || name == coremgr.SingName(id)) {
			m.DropSing(name)
		}
	}
	singRuntime.Lock()
	for k := range singRuntime.state {
		if (id == 0 || k == id) && !keep[coremgr.SingName(k)] {
			delete(singRuntime.state, k)
		}
	}
	singRuntime.Unlock()
	for k := range singRuntime.failed {
		if (id == 0 || k == id) && !keep[coremgr.SingName(k)] {
			delete(singRuntime.failed, k)
		}
	}
	if id == 0 {
		retireVPNPorts(m)
	}
	return result
}

// singAllowed reports whether the inbound may run now, counting traffic that is not
// in the database yet. Calling code holds singRuntime.
func singAllowed(in *model.Inbound, clients []model.Client, typ string) bool {
	now := time.Now().UnixMilli()
	expired := func(total, used, expiry int64) bool { return total > 0 && used >= total || expiry > 0 && expiry <= now }
	pending := int64(0)
	if t := singRuntime.totals[in.Tag]; t != nil {
		pending = t.Up + t.Down
	}
	if !in.Enable || expired(in.Total, in.Up+in.Down+pending, in.ExpiryTime) || !singUnaccounted(typ) && len(clients) != 1 {
		return false
	}
	if len(clients) != 1 {
		return true
	}
	u := clients[0]
	allowed := false
	for _, t := range in.ClientStats {
		if t.Email != u.Email {
			continue
		}
		extra := int64(0)
		if row := singRuntime.clients[u.Email]; row != nil {
			extra = row.Up + row.Down
		}
		allowed = t.Enable && u.Enable && !expired(t.Total, t.Up+t.Down+extra, t.ExpiryTime) && !expired(u.TotalGB, t.Up+t.Down+extra, u.ExpiryTime)
	}
	return allowed
}

func SingCommand(owner int, cmd CoreCommand) (string, error) {
	in := &cmd.Inbound
	svc := InboundService{}
	if cmd.Action == "singPreview" {
		var prev *model.Inbound
		if in.Id != 0 {
			old, e := svc.GetInbound(in.Id)
			if e != nil || old.UserId != owner || old.Protocol != model.SingBox {
				return "", errors.New("unknown inbound")
			}
			prev = old
			in.Tag = old.Tag
		} else {
			in.Tag = fmt.Sprintf("inbound-%d", in.Port)
		}
		in.Protocol = model.SingBox
		if err := prepareInboundVPN(prev, in); err != nil {
			return "", err
		}
		if err := checkSingServer(prev, in); err != nil {
			return "", err
		}
		if prev == nil {
			return "Validated. Creates one isolated sing-box process when enabled.", nil
		}
		users, _ := svc.GetClients(prev)
		next, _ := svc.GetClients(in)
		a, e := singInstance(prev, users, "preview", previewVPNPort)
		b, err := singInstance(in, next, "preview", previewVPNPort)
		if e == nil && err == nil && a.Version == b.Version && a.Options["config"] == b.Options["config"] && prev.VPNProfile == in.VPNProfile && a.Enabled == b.Enabled {
			return "No process restart for identical runtime settings. Quota and expiry can revoke access.", nil
		}
		return "Only this inbound restarts. All its flows and persistent sessions will close.", nil
	}
	id := in.Id
	if cmd.Action != "disconnect" && cmd.Action != "closeFlow" {
		id, _ = strconv.Atoi(strings.TrimPrefix(cmd.Instance.Name, "inbound-sb-"))
		if id < 1 || coremgr.SingName(id) != cmd.Instance.Name {
			return "", errors.New("invalid instance")
		}
	}
	old, e := svc.GetInbound(id)
	if e != nil || old.Protocol != model.SingBox || old.UserId != owner {
		return "", errors.New("unknown sing-box inbound")
	}
	m, e := Cores()
	if e != nil {
		return "", e
	}
	switch cmd.Action {
	case "closeFlow":
		epoch := m.SingEpoch(coremgr.SingName(id))
		singRuntime.Lock()
		s := singRuntime.state[id]
		current := s != nil && s.owner == owner && time.Since(s.observed) < 15*time.Second && s.epoch == epoch
		singRuntime.Unlock()
		if !cmd.Confirm || !current {
			return "", errors.New("confirm a current flow")
		}
		return "", s.closeFlow(cmd.FlowID)
	case "start", "stop":
		_, e = svc.SetInboundEnable(id, cmd.Action == "start")
	case "restart", "disconnect":
		if cmd.Action == "disconnect" {
			users, _ := svc.GetClients(old)
			if !cmd.Confirm || len(users) != 1 || cmd.Email != users[0].Email {
				return "", errors.New("confirm the assigned user")
			}
		}
		if !old.Enable {
			return "", errors.New("disabled inbound")
		}
		e = syncSing(id, true)
	case "switch", "rollback":
		if !cmd.Confirm {
			return "", errors.New("confirmation required")
		}
		var obj map[string]any
		if json.Unmarshal([]byte(old.Settings), &obj) != nil {
			return "", errors.New("invalid settings")
		}
		target := cmd.Instance.Version
		if cmd.Action == "rollback" {
			target, _ = obj["previous"].(string)
		}
		if target == "" || target == obj["version"] {
			return "", errors.New("select another installed version")
		}
		obj["previous"], obj["version"] = obj["version"], target
		raw, _ := json.Marshal(obj)
		next := *old
		next.Settings = string(raw)
		_, _, e = svc.UpdateInbound(&next)
	default:
		return "", errors.New("manage through Inbounds")
	}
	if e == nil && cmd.Action != "stop" && (cmd.Action == "start" || old.Enable) && m.SingEpoch(coremgr.SingName(id)) == 0 {
		e = errors.New("sing-box stopped, check maintenance, quota, expiry and users")
	}
	return "", e
}
