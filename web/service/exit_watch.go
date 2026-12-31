package service

import (
	"cmp"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/mhsanaei/3x-ui/v2/database/model"
	"github.com/mhsanaei/3x-ui/v2/logger"
	"github.com/mhsanaei/3x-ui/v2/util/json_util"
	"github.com/mhsanaei/3x-ui/v2/xray"

	"github.com/shirou/gopsutil/v4/net"
)

// The members of subscription exits are measured through the running core: a loopback
// SOCKS inbound has one account per member and one rule that leads it to that member.
const (
	exitProbeTag  = exitPrefix + "-probe"
	exitProbePort = 62791
	exitProbeMost = 500 // members that can be measured

	exitBeat      = 12 * time.Second // between two looks at the member in use
	exitRound     = 5 * time.Minute  // between two looks at all others
	exitTimeout   = 5 * time.Second
	exitSpeedSize = 5 << 20
	exitSpeedTime = 8 * time.Second
	exitSpeedAll  = 24 * time.Hour // speed of every member
	exitSpeedTop  = 6 * time.Hour  // and of the best ones
	exitSpeedBest = 5
	exitQuiet     = 1 << 20 // bytes a second the server may move while a speed test starts
	exitSpeedURL  = "https://speed.cloudflare.com/__down?bytes="
)

var exitProbePassword = rand.Text()

// addExitProbe adds the inbound and its rules for the members in a config, and points the
// rules of groups at their member in use. It comes last, when all rules exist.
func addExitProbe(cfg *xray.Config, subs []subExit, states map[string]model.ExitState, portFree func(string) bool) error {
	if len(subs) == 0 {
		return nil
	}
	routing, err := routingMap(cfg.RouterConfig)
	if err != nil {
		return err
	}
	old, _ := routing["rules"].([]any)
	pointGroups(old, subs, states)
	var accounts, rules []any
	var outbounds []string
	for _, sub := range subs {
		for _, m := range sub.members(states[sub.ID]) {
			outbounds = append(outbounds, sub.outbound(m))
		}
	}
	slices.Sort(outbounds) // so another order of the links changes nothing
	for i, outbound := range slices.Compact(outbounds) {
		if i == exitProbeMost {
			break // what does not fit stays unmeasured, which is not the same as dead
		}
		rules = append(rules, map[string]any{"type": "field", "ruleTag": fmt.Sprintf("%s-%d", exitProbeTag, i),
			"inboundTag": []string{exitProbeTag}, "user": []string{fmt.Sprintf("~probe%d", i)}, "outboundTag": outbound})
	}
	has := slices.ContainsFunc(cfg.InboundConfigs, func(i xray.InboundConfig) bool { return i.Tag == exitProbeTag })
	if len(rules) == 0 || !has && !portFree(fmt.Sprintf("127.0.0.1:%d", exitProbePort)) {
		routing["rules"] = old
		cfg.RouterConfig, err = json.Marshal(routing)
		return err
	}
	// a fixed set, so new members need no new inbound
	for i := range exitProbeMost {
		accounts = append(accounts, map[string]any{"user": fmt.Sprintf("~probe%d", i), "pass": exitProbePassword})
	}
	rules = append(rules, map[string]any{"type": "field", "ruleTag": exitProbeTag + "-end", "inboundTag": []string{exitProbeTag}, "outboundTag": exitBlock})
	routing["rules"] = append(rules, old...)
	if cfg.RouterConfig, err = json.Marshal(routing); err != nil {
		return err
	}
	if !has {
		settings, err := json.Marshal(map[string]any{"auth": "password", "accounts": accounts})
		if err != nil {
			return err
		}
		cfg.InboundConfigs = append(slices.Clone(cfg.InboundConfigs), xray.InboundConfig{Tag: exitProbeTag, Listen: json_util.RawMessage(`"127.0.0.1"`),
			Port: exitProbePort, Protocol: "socks", Settings: settings})
	}
	return nil
}

// exitPortFree also accepts the port the running core already serves for this.
func exitPortFree(address string) bool {
	if core := currentCore(); core != nil && core.IsRunning() && core.GetConfig() != nil &&
		slices.ContainsFunc(core.GetConfig().InboundConfigs, func(i xray.InboundConfig) bool { return i.Tag == exitProbeTag }) {
		return true
	}
	return canListen(address)
}

// probeUsers reads which account of the running core leads to which member.
func probeUsers(cfg *xray.Config) map[string]string {
	var routing struct {
		Rules []struct {
			RuleTag, OutboundTag string
			User                 []string
		}
	}
	_ = json.Unmarshal(cfg.RouterConfig, &routing)
	users := map[string]string{}
	for _, rule := range routing.Rules {
		if strings.HasPrefix(rule.RuleTag, exitProbeTag+"-") && len(rule.User) == 1 {
			users[rule.OutboundTag] = rule.User[0]
		}
	}
	return users
}

// exitGet asks for a page through one member and returns the bytes and the time it took.
// Every request opens a new connection: an old one says nothing about new ones.
func exitGet(ctx context.Context, user, address string, limit int64) (int64, time.Duration, error) {
	transport := &http.Transport{DisableKeepAlives: true, DisableCompression: true,
		Proxy: http.ProxyURL(&url.URL{Scheme: "socks5", Host: fmt.Sprintf("127.0.0.1:%d", exitProbePort), User: url.UserPassword(user, exitProbePassword)})}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, address, nil)
	if err != nil {
		return 0, 0, err
	}
	start := time.Now()
	resp, err := client.Do(req)
	if err != nil {
		return 0, 0, err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 400 {
		return 0, 0, errors.New(resp.Status)
	}
	n, err := io.Copy(io.Discard, io.LimitReader(resp.Body, limit))
	return n, time.Since(start), err
}

type exitWatch struct {
	sync.Mutex
	selectors map[string]*exitSelector
	rounds    map[string]time.Time
	busy      map[string]bool // exits that are being looked at, so a slow one delays no other
	speedDay  string
	speedUsed int64
}

var (
	exitWatcher = exitWatch{selectors: map[string]*exitSelector{}, rounds: map[string]time.Time{}, busy: map[string]bool{}}
	exitSlots   = make(chan struct{}, 8) // looks at members nobody is waiting for
)

// once runs f unless the last run for the same thing is still going.
func (w *exitWatch) once(what string, f func()) (done <-chan struct{}) {
	w.Lock()
	defer w.Unlock()
	end := make(chan struct{})
	if w.busy[what] {
		close(end)
		return end
	}
	w.busy[what] = true
	go func() {
		defer close(end)
		defer func() {
			w.Lock()
			defer w.Unlock()
			delete(w.busy, what)
		}()
		f()
	}()
	return end
}

// WatchExits keeps every subscription exit on its best member until ctx ends.
func (s *XrayService) WatchExits(ctx context.Context) {
	ticker := time.NewTicker(exitBeat)
	defer ticker.Stop()
	speed := time.NewTicker(time.Minute)
	defer speed.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			s.watchOnce(ctx)
		case <-speed.C:
			go s.testSpeed(ctx) // must not hold up the look at the members in use
		}
	}
}

func (s *XrayService) watchOnce(ctx context.Context) {
	core := currentCore()
	if core == nil || !core.IsRunning() {
		return
	}
	subs := appliedSubs(core.GetConfig())
	if len(subs) == 0 {
		return
	}
	address, err := s.settingService.GetXrayOutboundTestUrl()
	if err != nil {
		return
	}
	at := newExitProbe(core, address) // before the states: a move in between makes it stale
	states, err := exitStates(subs)
	if err != nil {
		return
	}
	// Subscriptions first: a group with one in it only leaves when that has nothing left that
	// works. Once the subscription moved, this look of the group is stale and counts for nothing.
	slices.SortStableFunc(subs, func(a, b subExit) int { return cmp.Compare(len(a.group), len(b.group)) })
	watched := map[string]<-chan struct{}{}
	for _, sub := range subs {
		members := sub.members(states[sub.ID])
		if len(members) == 0 {
			continue
		}
		current := inUse(states[sub.ID], members)
		exitWatcher.Lock()
		if exitWatcher.selectors[sub.ID] == nil { // before the looks at all members, which go on by themselves
			exitWatcher.selectors[sub.ID] = &exitSelector{}
		}
		exitWatcher.Unlock()
		var before []<-chan struct{}
		for _, m := range sub.group {
			if done := watched[m.Name]; done != nil && m.Key == current {
				before = append(before, done)
			}
		}
		watched[sub.Tag] = exitWatcher.once(sub.ID, func() {
			for _, done := range before {
				<-done
			}
			// or a list that gets another beginning moves everybody to an exit nobody tried
			if sub.group != nil && states[sub.ID].Choice != current {
				if _, err := s.moveExit(sub.ID, current, current, false); err != nil {
					logger.Warningf("exit %s: %v", sub.Tag, err)
				}
			}
			s.watchExit(ctx, at, sub, members, current)
		})
		exitWatcher.Lock()
		every := exitRound
		if len(members) > 30 { // each look is a new connection, which adds up
			every *= 2
		}
		round := time.Since(exitWatcher.rounds[sub.ID]) > every
		if round {
			exitWatcher.rounds[sub.ID] = time.Now()
		}
		exitWatcher.Unlock()
		if !round {
			continue
		}
		exitWatcher.once(sub.ID+" all", func() {
			var wg sync.WaitGroup
			for _, m := range members {
				if m.Key != current {
					wg.Go(func() {
						exitSlots <- struct{}{}
						defer func() { <-exitSlots }()
						at.look(ctx, sub, m)
					})
				}
			}
			wg.Wait()
		})
	}
}

// exitProbe measures through the core as it was configured when it was made. What comes
// back after a change is worth nothing: the account may lead to another member by then.
type exitProbe struct {
	core    *xray.Process
	config  *xray.Config
	users   map[string]string
	address string
}

func newExitProbe(core *xray.Process, address string) *exitProbe {
	config := core.GetConfig()
	return &exitProbe{core, config, probeUsers(config), address}
}

func (p *exitProbe) stale() bool { return currentCore() != p.core || p.core.GetConfig() != p.config }

// look measures one member once. known is false when there is nothing to learn from it.
func (p *exitProbe) look(ctx context.Context, sub subExit, m model.ExitMember) (ok, known bool) {
	user := p.users[sub.outbound(m)]
	if user == "" || p.stale() {
		return false, false
	}
	limited, cancel := context.WithTimeout(ctx, exitTimeout)
	defer cancel()
	_, took, err := exitGet(limited, user, p.address, 64<<10)
	if ctx.Err() != nil || p.stale() {
		return false, false
	}
	exitWatcher.Lock()
	defer exitWatcher.Unlock()
	if selector := exitWatcher.selectors[sub.ID]; selector != nil {
		selector.stats(m.Key).add(exitSample{at: time.Now(), ok: err == nil, ms: float64(took.Milliseconds())})
	}
	return err == nil, true
}

// watchExit looks at the member in use and moves the exit when that is right.
func (s *XrayService) watchExit(ctx context.Context, at *exitProbe, sub subExit, members []model.ExitMember, current string) {
	exitWatcher.Lock()
	selector := exitWatcher.selectors[sub.ID]
	if selector == nil { // forgotten since: the exit is gone
		exitWatcher.Unlock()
		return
	}
	keys := make([]string, len(members))
	names := map[string]string{}
	for i, m := range members {
		keys[i], names[m.Key] = m.Key, cmp.Or(m.Name, m.Key)
	}
	selector.keep(keys)
	if (selector.order != nil) != sub.ordered {
		selector.forgetLeads() // they mean something else now
	}
	selector.order = nil
	if sub.ordered {
		selector.order = keys
	}
	exitWatcher.Unlock()

	begin := time.Now()
	using := members[slices.Index(keys, current)]
	ok, known := at.look(ctx, sub, using)
	if known && !ok { // looked at again at once
		if ok, known = at.look(ctx, sub, using); known && !ok && !sub.subWorks(using) {
			at.replacement(ctx, sub, members, current)
		}
	}
	if !ok && sub.subWorks(using) {
		return
	}
	exitWatcher.Lock()
	next, better := selector.next(time.Now(), current, begin)
	exitWatcher.Unlock()
	if next == current || at.stale() {
		return
	}
	moved, err := s.moveExit(sub.ID, next, current, false)
	if err != nil {
		logger.Warningf("exit %s: %v", sub.Tag, err)
	}
	if !moved {
		return
	}
	if better {
		exitWatcher.Lock()
		selector.moved(time.Now())
		exitWatcher.Unlock()
	}
	logger.Infof("exit %s moves to %s", sub.Tag, next)
	connectionNotice(names[current], names[next], cmp.Or(sub.Name, sub.Tag))
}

// replacement looks at all other members at once, and no longer than a second after the
// first one that works: people are waiting. With an order it waits for the ones before that
// too, or a slow tunnel would lose its turn to the server's own address.
func (p *exitProbe) replacement(ctx context.Context, sub subExit, members []model.ExitMember, current string) {
	limited, cancel := context.WithCancel(ctx)
	defer cancel()
	slots, results := make(chan struct{}, 16), make(chan exitAnswer, len(members))
	for i, m := range members {
		go func() {
			if m.Key == current {
				results <- exitAnswer{i, false}
				return
			}
			slots <- struct{}{}
			defer func() { <-slots }()
			ok := false
			if limited.Err() == nil {
				ok, _ = p.look(limited, sub, m)
			}
			results <- exitAnswer{i, ok}
		}()
	}
	var enough <-chan time.Time
	answers := make([]*exitAnswer, len(members))
	for range members {
		select {
		case answer := <-results:
			answers[answer.member] = &answer
			if sub.ordered {
				if firstAnswered(answers) {
					return
				}
			} else if answer.ok && enough == nil {
				enough = time.After(time.Second)
			}
		case <-enough:
			return
		}
	}
}

type exitAnswer struct {
	member int
	ok     bool
}

// firstAnswered tells whether a member works and all before it are known not to.
func firstAnswered(answers []*exitAnswer) bool {
	for _, a := range answers {
		if a == nil || a.ok {
			return a != nil
		}
	}
	return false
}

var speedTest sync.Mutex

// testSpeed downloads through one member that is due, when the server is quiet and the
// daily allowance has room. One test at a time: two would measure each other.
func (s *XrayService) testSpeed(ctx context.Context) {
	if !speedTest.TryLock() {
		return
	}
	defer speedTest.Unlock()
	core := currentCore()
	if core == nil || !core.IsRunning() {
		return
	}
	subs := appliedSubs(core.GetConfig())
	if len(subs) == 0 {
		return
	}
	if _, err := exitStates(subs); err != nil {
		return
	}
	at := newExitProbe(core, "")
	id, key, user := dueForSpeed(subs, at.users, time.Now())
	if id == "" || !serverQuiet(ctx) {
		return
	}
	day, err := s.reserveSpeed(exitSpeedSize)
	if err != nil || day == "" {
		return
	}
	limited, cancel := context.WithTimeout(ctx, exitSpeedTime)
	defer cancel()
	start := time.Now()
	n, _, _ := exitGet(limited, user, exitSpeedURL+strconv.Itoa(exitSpeedSize), exitSpeedSize)
	took := time.Since(start)
	s.returnSpeed(day, exitSpeedSize-n)
	if at.stale() {
		return
	}
	exitWatcher.Lock()
	defer exitWatcher.Unlock()
	if selector := exitWatcher.selectors[id]; selector != nil {
		m := selector.stats(key)
		m.speedAt = time.Now()
		if n > 64<<10 { // less says nothing: the test itself failed
			m.mbps = float64(n) * 8 / 1e6 / took.Seconds()
		}
	}
}

// dueForSpeed picks the living member whose test is the longest overdue: all once a day,
// the best ones more often.
func dueForSpeed(subs []subExit, users map[string]string, now time.Time) (id, key, user string) {
	exitWatcher.Lock()
	defer exitWatcher.Unlock()
	var overdue time.Duration
	for _, sub := range subs {
		selector := exitWatcher.selectors[sub.ID]
		if selector == nil {
			continue
		}
		var living []string
		for k, m := range selector.members {
			if m.alive(now) {
				living = append(living, k)
			}
		}
		slices.SortFunc(living, func(a, b string) int {
			x, y := selector.members[a], selector.members[b]
			return cmp.Or(cmp.Compare(y.score(true), x.score(true)), cmp.Compare(y.score(false), x.score(false)), cmp.Compare(a, b))
		})
		for i, k := range living {
			every := exitSpeedAll
			if i < exitSpeedBest {
				every = exitSpeedTop
			}
			late := now.Sub(selector.members[k].speedAt) - every
			outbound := sub.Tag + "/" + k
			if i := slices.IndexFunc(sub.group, func(m model.ExitMember) bool { return m.Key == k }); i >= 0 {
				outbound = sub.outbound(sub.group[i])
			}
			if u := users[outbound]; u != "" && late > overdue {
				id, key, user, overdue = sub.ID, k, u, late
			}
		}
	}
	return id, key, user
}

// serverQuiet looks at the traffic of all interfaces for a second.
func serverQuiet(ctx context.Context) bool {
	total := func() uint64 {
		stats, err := net.IOCountersWithContext(ctx, false)
		if err != nil || len(stats) == 0 {
			return 0
		}
		return stats[0].BytesRecv + stats[0].BytesSent
	}
	before := total()
	select {
	case <-ctx.Done():
		return false
	case <-time.After(time.Second):
	}
	return total()-before < exitQuiet
}

// reserveSpeed takes bytes from the daily allowance before they are used, and keeps the
// count over a restart of the panel. It returns the day they count for, or "" when nothing
// is left.
func (s *XrayService) reserveSpeed(n int64) (day string, err error) {
	limit, err := s.settingService.GetExitTestDailyMB()
	if err != nil {
		return "", err
	}
	exitWatcher.Lock()
	defer exitWatcher.Unlock()
	if err := s.loadSpeedMeter(); err != nil || exitWatcher.speedUsed+n > int64(limit)<<20 {
		return "", err
	}
	return exitWatcher.speedDay, s.countSpeed(n)
}

func (s *XrayService) returnSpeed(day string, n int64) {
	exitWatcher.Lock()
	defer exitWatcher.Unlock()
	if day == exitWatcher.speedDay {
		_ = s.countSpeed(-n)
	}
}

func (s *XrayService) countSpeed(n int64) error {
	used := max(0, exitWatcher.speedUsed+n)
	if err := s.settingService.setString("exitTestUsed", fmt.Sprintf("%s %d", exitWatcher.speedDay, used)); err != nil {
		return err
	}
	exitWatcher.speedUsed = used
	return nil
}

// loadSpeedMeter starts a new day, or continues the stored one after a restart.
func (s *XrayService) loadSpeedMeter() error {
	today := time.Now().Format(time.DateOnly)
	if exitWatcher.speedDay == today {
		return nil
	}
	text, err := s.settingService.getString("exitTestUsed")
	if err != nil {
		return err
	}
	exitWatcher.speedDay, exitWatcher.speedUsed = today, 0
	if day, used, ok := strings.Cut(text, " "); ok && day == today {
		exitWatcher.speedUsed, _ = strconv.ParseInt(used, 10, 64)
	}
	return nil
}

// bestMeasured is the best living member among some, or "".
func bestMeasured(exit string, keys []string) string {
	exitWatcher.Lock()
	defer exitWatcher.Unlock()
	selector := exitWatcher.selectors[exit]
	if selector == nil {
		return ""
	}
	selector.keep(keys)
	return selector.best(time.Now(), "", selector.bySpeed(time.Now(), ""), time.Time{})
}
