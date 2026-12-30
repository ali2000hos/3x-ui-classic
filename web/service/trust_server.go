package service

import (
	"context"
	"encoding/json"
	"errors"
	"maps"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/mhsanaei/3x-ui/v2/coremgr"
	"github.com/mhsanaei/3x-ui/v2/database"
	"github.com/mhsanaei/3x-ui/v2/database/model"
	"github.com/mhsanaei/3x-ui/v2/logger"
	"github.com/mhsanaei/3x-ui/v2/sidecar"
	"github.com/mhsanaei/3x-ui/v2/xray"
)

type trustConfig struct {
	Hostname, Address, Certificate, PrivateKey, Protocol, Version, Previous string
	MetricsPort                                                             int
	Clients                                                                 []model.Client
}

func trustUser(u model.Client) coremgr.TrustTunnelUser {
	return coremgr.TrustTunnelUser{Username: u.Email, Password: u.Password, MaxConnections: u.SessionLimit}
}

func validateTrustUsers(settings string) error {
	var c trustConfig
	if json.Unmarshal([]byte(settings), &c) != nil {
		return errors.New("invalid TrustTunnel settings")
	}
	return c.validateUsers()
}

func (c trustConfig) validateUsers() error {
	seen := map[string]bool{}
	for _, u := range c.Clients {
		if len(u.Password) < 12 || seen[u.Email] || u.SessionLimit > 65535 || !trustUser(u).Valid() {
			return errors.New("use unique TrustTunnel usernames and passwords of at least 12 bytes without quotes, backslashes, controls or surrounding whitespace")
		}
		seen[u.Email] = true
	}
	return nil
}

func (c trustConfig) profile(u model.Client) coremgr.TrustTunnelProfile {
	return coremgr.TrustTunnelProfile{Hostname: c.Hostname, Address: c.Address, Username: u.Email, Password: u.Password, Protocol: "http2"}
}

func TrustProfile(in *model.Inbound, email string) (coremgr.TrustTunnelProfile, error) {
	var cfg trustConfig
	if in != nil && in.Protocol == model.TrustTunnel && json.Unmarshal([]byte(in.Settings), &cfg) == nil {
		for _, u := range cfg.Clients {
			if u.Email == email {
				return cfg.profile(u), nil
			}
		}
	}
	return coremgr.TrustTunnelProfile{}, errors.New("TrustTunnel client unavailable")
}
func accountServerName(in *model.Inbound) string {
	if in.Protocol == model.Mieru {
		return coremgr.MieruName(in.Id)
	}
	return coremgr.ServerName(in.Id)
}

func MieruShare(in *model.Inbound, email string) string {
	var cfg trustConfig
	if in != nil && in.Protocol == model.Mieru && json.Unmarshal([]byte(in.Settings), &cfg) == nil {
		for _, u := range cfg.Clients {
			if u.Email == email {
				return coremgr.MieruLink(cfg.Address, in.Port, cfg.Protocol, trustUser(u))
			}
		}
	}
	return ""
}

func validateMieruUsers(settings string) error {
	var c trustConfig
	if json.Unmarshal([]byte(settings), &c) != nil || c.validateUsers() != nil {
		return errors.New("invalid or duplicate Mieru credentials")
	}
	for _, u := range c.Clients {
		if !coremgr.MieruAccount(trustUser(u)) {
			return errors.New("Mieru requires a name up to 64 bytes, password 12–64 bytes and no session limit")
		}
	}
	return nil
}

func trustInstance(in *model.Inbound, c trustConfig, users []coremgr.TrustTunnelUser) coremgr.Instance {
	listen := strings.Trim(in.Listen, "[]")
	if listen == "" {
		listen = "0.0.0.0"
	}
	data, _ := json.Marshal(users)
	if in.Protocol == model.Mieru {
		return coremgr.Instance{Kind: coremgr.MieruServer, Name: coremgr.MieruName(in.Id), Version: c.Version, Previous: c.Previous, Enabled: in.Enable && len(users) > 0, Port: in.Port, Options: map[string]string{"protocol": c.Protocol, "address": c.Address, "listen": listen, "users": string(data)}}
	}
	return coremgr.Instance{Kind: coremgr.ServerKind, Name: coremgr.ServerName(in.Id), Version: c.Version, Previous: c.Previous, Enabled: in.Enable && len(users) > 0, Port: in.Port, Options: map[string]string{
		"hostname": c.Hostname, "listen": listen, "address": c.Address, "certificate": c.Certificate, "privateKey": c.PrivateKey, "protocol": c.Protocol, "metricsPort": strconv.Itoa(c.MetricsPort), "users": string(data)}}
}
func checkTrustServer(in *model.Inbound) error {
	var cfg trustConfig
	if err := json.Unmarshal([]byte(in.Settings), &cfg); err != nil {
		return err
	}
	if in.Protocol == model.Mieru {
		if err := validateMieruUsers(in.Settings); err != nil {
			return err
		}
		m, err := Cores()
		if err != nil {
			return err
		}
		users := []coremgr.TrustTunnelUser{}
		for _, u := range cfg.Clients {
			users = append(users, trustUser(u))
		}
		return m.CheckServer(trustInstance(in, cfg, users))
	}
	if cfg.Address == "" {
		return errors.New("enter an advertised TrustTunnel host:port")
	}
	if err := cfg.validateUsers(); err != nil {
		return err
	}
	if cfg.MetricsPort < 1024 || cfg.MetricsPort > 65535 || cfg.MetricsPort == in.Port {
		return errors.New("choose a separate local metrics port")
	}
	m, err := Cores()
	if err != nil {
		return err
	}
	users := []coremgr.TrustTunnelUser{}
	for _, u := range cfg.Clients {
		if _, e := cfg.profile(u).Link(); e != nil {
			return e
		}
		users = append(users, trustUser(u))
	}
	i := trustInstance(in, cfg, users)
	if err = m.CheckServer(i); err != nil {
		return err
	}
	_, port := m.ServerEpoch(i.Name)
	if port != cfg.MetricsPort {
		l, e := net.Listen("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(cfg.MetricsPort)))
		if e != nil {
			return errors.New("TrustTunnel metrics port in use")
		}
		l.Close()
	}
	return nil
}

type trustSample struct {
	epoch   int64
	last    map[string][2]int64
	counts  map[string]int
	blocked map[string]time.Time
	at      time.Time
}

// The lock is never held while waiting for a process, the manager or the database:
// the accounting of every core needs it.
var trustRuntime = struct {
	sync.Mutex
	state    map[int]*trustSample
	clients  []*xray.ClientTraffic
	inbounds []*xray.Traffic
}{state: map[int]*trustSample{}}

// Verified on the pinned endpoint with an asymmetric download. Direction names
// are relative to the endpoint's outbound socket, not the subscriber.
func (s *trustSample) delta(epoch int64, rows []coremgr.TrustTunnelStat, allowed map[string]bool) ([]*xray.ClientTraffic, int64, int64) {
	if epoch != s.epoch {
		s.epoch = epoch
		s.last = map[string][2]int64{}
	}
	s.at = time.Now()
	s.counts = map[string]int{}
	var clients []*xray.ClientTraffic
	var up, down int64
	for _, row := range rows {
		if !allowed[row.Username] || row.Inbound < 0 || row.Outbound < 0 {
			continue
		}
		if _, ok := s.counts[row.Username]; ok {
			continue
		}
		s.counts[row.Username] = row.Sessions
		old := s.last[row.Username]
		u, d := row.Outbound-old[0], row.Inbound-old[1]
		if u < 0 {
			u = row.Outbound
		}
		if d < 0 {
			d = row.Inbound
		}
		s.last[row.Username] = [2]int64{row.Outbound, row.Inbound}
		if u > 0 || d > 0 {
			clients = append(clients, &xray.ClientTraffic{Email: row.Username, Up: u, Down: d})
			up += u
			down += d
		}
	}
	return clients, up, down
}
func trustCounts(id int) map[string]int {
	trustRuntime.Lock()
	defer trustRuntime.Unlock()
	if s := trustRuntime.state[id]; s != nil && time.Since(s.at) < 30*time.Second {
		return maps.Clone(s.counts)
	}
	return nil
}
func CollectTrust() ([]*xray.ClientTraffic, []*xray.Traffic) {
	trustRuntime.Lock()
	defer trustRuntime.Unlock()
	// Multiple samples per traffic tick must become one delta per email.
	grouped := map[string]*xray.ClientTraffic{}
	for _, t := range trustRuntime.clients {
		if prev := grouped[t.Email]; prev != nil {
			prev.Up += t.Up
			prev.Down += t.Down
		} else {
			grouped[t.Email] = t
		}
	}
	out := make([]*xray.ClientTraffic, 0, len(grouped))
	for _, t := range grouped {
		out = append(out, t)
	}
	totals := trustRuntime.inbounds
	trustRuntime.clients = nil
	trustRuntime.inbounds = nil
	return out, totals
}
func ReconcileTrust() { _ = syncTrust(0) }

// Serialize snapshots and process changes separately from the account readers.
// accountSessions can hold a DB transaction while reading trustCounts.
var trustReconcile sync.Mutex

// trustRows leaves the clients out of a disabled inbound: they only matter for the
// last sample of a process that still runs.
func trustRows(m *coremgr.Manager) ([]model.Inbound, error) {
	db := database.GetDB()
	var rows, ins []model.Inbound
	if err := db.Select("id", "tag", "listen", "port", "protocol", "enable",
		"CASE WHEN NOT enable AND json_valid(settings) THEN json_remove(settings, '$.clients') ELSE '' END AS settings").
		Where("protocol IN ?", []model.Protocol{model.TrustTunnel, model.Mieru}).Find(&rows).Error; err != nil {
		return nil, err
	}
	var full []int
	for _, in := range rows {
		if epoch, _ := m.ServerEpoch(accountServerName(&in)); in.Enable || epoch != 0 {
			full = append(full, in.Id)
		} else {
			ins = append(ins, in)
		}
	}
	if len(full) == 0 {
		return ins, nil
	}
	rows = nil
	err := db.Preload("ClientStats").Where("id IN ?", full).Find(&rows).Error
	return append(ins, rows...), err
}

func syncTrust(restart int) error {
	trustReconcile.Lock()
	defer trustReconcile.Unlock()
	m, err := Cores()
	if err != nil {
		return err
	}
	ins, err := trustRows(m)
	if err != nil {
		return err
	}
	keep := map[string]bool{}
	next := map[int]*trustSample{}
	var polls []*trustPoll
	trustRuntime.Lock()
	for _, in := range ins {
		p := &trustPoll{in: in, name: accountServerName(&in)}
		if json.Unmarshal([]byte(in.Settings), &p.cfg) != nil {
			continue
		}
		keep[p.name] = true
		p.s = trustRuntime.state[in.Id]
		if p.s == nil {
			p.s = &trustSample{blocked: map[string]time.Time{}}
		}
		next[in.Id] = p.s
		polls = append(polls, p)
	}
	trustRuntime.Unlock()
	sidecar.Poll(polls, func(ctx context.Context, p *trustPoll) { p.fetch(ctx, m) })
	var result error
	for _, p := range polls {
		in := p.in
		now := time.Now()
		trustRuntime.Lock()
		p.s.counts = nil
		if p.ok {
			allowed := map[string]bool{}
			for _, u := range p.cfg.Clients {
				allowed[u.Email] = true
			}
			clients, u, d := p.s.delta(p.epoch, p.rows, allowed)
			trustRuntime.clients = append(trustRuntime.clients, clients...)
			if u+d > 0 {
				trustRuntime.inbounds = append(trustRuntime.inbounds, &xray.Traffic{Tag: in.Tag, IsInbound: true, Up: u, Down: d})
			}
		}
		if in.ExpiryTime > 0 && in.ExpiryTime <= now.UnixMilli() || in.Total > 0 && in.Up+in.Down >= in.Total {
			in.Enable = false
		}
		users := p.s.eligible(in, p.cfg, now)
		trustRuntime.Unlock()
		if e := m.SyncServer(trustInstance(&in, p.cfg, users), restart == in.Id); e != nil {
			logger.Warningf("%s inbound %d failed to start, check Core Manager", in.Protocol, in.Id)
			if restart == in.Id {
				result = e
			}
		}
		if current, _ := m.ServerEpoch(p.name); current != p.epoch {
			trustRuntime.Lock()
			p.s.counts = nil
			trustRuntime.Unlock()
		}
	}
	trustRuntime.Lock()
	trustRuntime.state = next
	trustRuntime.Unlock()
	m.PruneServers(keep)
	return result
}

// trustPoll is one inbound of a pass. ok is false when its process did not answer.
type trustPoll struct {
	in    model.Inbound
	cfg   trustConfig
	name  string
	s     *trustSample
	epoch int64
	rows  []coremgr.TrustTunnelStat
	ok    bool
}

func (p *trustPoll) fetch(ctx context.Context, m *coremgr.Manager) {
	epoch, port := m.ServerEpoch(p.name)
	if p.epoch = epoch; epoch == 0 {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, 1500*time.Millisecond)
	defer cancel()
	var e error
	if p.in.Protocol == model.Mieru {
		p.rows, e = m.MieruStats(ctx, p.in.Id)
	} else {
		p.rows, e = coremgr.TrustTunnelClients(ctx, port)
	}
	current, _ := m.ServerEpoch(p.name)
	p.ok = e == nil && current == epoch
}

func (s *trustSample) eligible(in model.Inbound, cfg trustConfig, now time.Time) []coremgr.TrustTunnelUser {
	if s.blocked == nil {
		s.blocked = map[string]time.Time{}
	}
	for name, until := range s.blocked {
		if !until.After(now) {
			delete(s.blocked, name)
		}
	}
	spent := map[string]bool{}
	for _, t := range in.ClientStats {
		spent[t.Email] = !t.Enable || t.Total > 0 && t.Up+t.Down >= t.Total || t.ExpiryTime > 0 && t.ExpiryTime <= now.UnixMilli()
	}
	users := []coremgr.TrustTunnelUser{}
	for _, u := range cfg.Clients {
		if u.SessionLimit == 0 {
			delete(s.blocked, u.Email)
		} else if s.counts[u.Email] > u.SessionLimit {
			s.blocked[u.Email] = now.Add(time.Minute)
		}
		if u.Enable && !spent[u.Email] && (u.ExpiryTime <= 0 || u.ExpiryTime > now.UnixMilli()) && !s.blocked[u.Email].After(now) {
			users = append(users, trustUser(u))
		}
	}

	return users
}

func trustHealth(ctx context.Context, in *model.Inbound) HealthStep {
	m, e := Cores()
	if e != nil {
		return HealthStep{"TrustTunnel", "fail", "Manager unavailable"}
	}
	epoch, port := m.ServerEpoch(coremgr.ServerName(in.Id))
	if epoch == 0 {
		return HealthStep{"TrustTunnel", "fail", "No running endpoint, check installed version and eligible users"}
	}
	rows, e := coremgr.TrustTunnelClients(ctx, port)
	if e != nil {
		return HealthStep{"TrustTunnel", "fail", "Local metrics unavailable"}
	}
	for _, r := range rows {
		if r.Sessions > 0 {
			return HealthStep{"TrustTunnel", "observed", "Authenticated sessions observed. Transfer not tested."}
		}
	}
	return HealthStep{"TrustTunnel", "local", "Management endpoint responded. No authenticated session observed."}
}

func TrustAction(owner, id int, cmd CoreCommand) error {
	svc := InboundService{}
	in, err := svc.GetInbound(id)
	if err != nil || in.UserId != owner || (in.Protocol != model.TrustTunnel && in.Protocol != model.Mieru) || accountServerName(in) != cmd.Instance.Name {
		return errors.New("invalid managed inbound")
	}
	switch cmd.Action {
	case "start", "stop":
		if _, e := svc.SetInboundEnable(id, cmd.Action == "start"); e != nil {
			return e
		}
	case "restart":
		if !in.Enable {
			return errors.New("enable inbound before restarting")
		}
	case "switch", "rollback":
		if !cmd.Confirm {
			return errors.New("confirmation required")
		}
		var config map[string]any
		if json.Unmarshal([]byte(in.Settings), &config) != nil {
			return errors.New("invalid settings")
		}
		target := cmd.Instance.Version
		if cmd.Action == "rollback" {
			target, _ = config["previous"].(string)
		}
		if target == "" || target == config["version"] {
			return errors.New("choose another installed release")
		}
		config["previous"], config["version"] = config["version"], target
		data, _ := json.Marshal(config)
		in.Settings = string(data)
		if _, _, e := svc.UpdateInbound(in); e != nil {
			return e
		}
	default:
		return errors.New("edit or delete via Inbounds")
	}
	if e := syncTrust(id); e != nil {
		return e
	}
	if cmd.Action == "start" || cmd.Action == "restart" {
		m, e := Cores()
		if e != nil {
			return e
		}
		if epoch, _ := m.ServerEpoch(cmd.Instance.Name); epoch == 0 {
			return errors.New("server did not start, check expiry, quotas and eligible users")
		}
	}
	return nil
}
