package service

import (
	"bytes"
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"maps"
	"math"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/mhsanaei/3x-ui/v2/database"
	"github.com/mhsanaei/3x-ui/v2/database/model"
	"github.com/mhsanaei/3x-ui/v2/logger"
	"github.com/mhsanaei/3x-ui/v2/util/common"
	"github.com/mhsanaei/3x-ui/v2/util/destination"
	"github.com/mhsanaei/3x-ui/v2/util/sharelink"
	"github.com/mhsanaei/3x-ui/v2/util/xraycompat"
	"github.com/mhsanaei/3x-ui/v2/xray"

	"gorm.io/gorm/clause"
)

// An exit can be fed by the subscription of another server. The template holds the entry
// and a balancer with the tag of the exit, which manual rules can use like any other. There
// it only selects a block outbound, which is what an older panel would then use. The
// configurations of the subscription are outbounds "<tag>/<key>" that only exist in the
// config of the core, so a refresh never touches what an admin is editing.
const (
	exitMaxMembers = 100
	exitRetry      = 5 * time.Minute
)

// FetchShareLinks downloads the links of a subscription with the guards for addresses the
// admin of another server controls. The sub package sets it, as it does the share links.
var FetchShareLinks func(address string) ([]string, error)

type subExit struct {
	Exit
	URL     string
	Hours   int
	group   []model.ExitMember // instead of a subscription
	ordered bool               // the group uses the first member that works, not the best
	via     map[string]subVia  // of a group: what its members that are subscriptions use now
}

type subVia struct{ exit, key, outbound string }

// subWorks tells whether a member of a group is a subscription that still has something to go
// on with. That is for its own watch to say: a group that judged it by its own looks could
// leave before the other configurations were tried.
func (e *subExit) subWorks(m model.ExitMember) bool {
	via := e.via[m.Name]
	if via.key == "" {
		return false
	}
	exitWatcher.Lock()
	defer exitWatcher.Unlock()
	selector := exitWatcher.selectors[via.exit]
	return selector != nil && selector.stats(via.key).failedInARow() < exitDeadRuns
}

// stateID keeps what is known of each address apart: a new one is downloaded before it is
// applied, while the core still runs with the members of the old one.
func (e *subExit) stateID() string {
	if e.URL == "" {
		return e.ID
	}
	return e.ID + "/" + destination.ID(e.URL)
}

// members lists the configurations an exit can use now.
func (e *subExit) members(state model.ExitState) []model.ExitMember {
	if e.URL == "" {
		return e.group
	}
	if state.Source != e.URL { // never use the configurations of another address
		return nil
	}
	return exitMembers(state)
}

func groupMembers(tags []string) (members []model.ExitMember) {
	for _, tag := range tags {
		key := destination.ID(tag)
		if tag == "" || strings.HasPrefix(tag, "~") || slices.ContainsFunc(members, func(m model.ExitMember) bool { return m.Key == key }) {
			continue
		}
		members = append(members, model.ExitMember{Key: key, Name: tag})
	}
	return members
}

// outbound is the tag a member has in the core.
func (e *subExit) outbound(m model.ExitMember) string {
	if e.URL == "" {
		return cmp.Or(e.via[m.Name].outbound, m.Name)
	}
	return e.Tag + "/" + m.Key
}

// using is the member an exit sends its traffic to and its outbound, which blocks when
// there is none.
func (e *subExit) using(state model.ExitState) (key, outbound string) {
	members := e.members(state)
	key = inUse(state, members)
	for _, m := range members {
		if m.Key == key {
			return key, e.outbound(m)
		}
	}
	return "", exitBlock
}

// pointGroups sends the rules of a group straight to the member in use: the core prefers
// the outboundTag of a rule that also has a balancerTag. A balancer could not do it, since it
// finds outbounds by the beginning of their tag and leaves through the default outbound
// while a portal is not connected. A missing outbound in a rule fails instead.
func pointGroups(rules []any, subs []subExit, states map[string]model.ExitState) {
	for _, sub := range subs {
		if sub.URL != "" {
			continue
		}
		_, outbound := sub.using(states[sub.ID])
		for _, r := range rules {
			if rule, _ := r.(map[string]any); rule != nil && rule["balancerTag"] == sub.Tag {
				rule["outboundTag"] = outbound
			}
		}
	}
}

func (s *exitSource) subs() (out []subExit) {
	for _, e := range s.Exits {
		if (e.Source.URL != "" || len(e.Source.Tags) > 0) && destination.ValidID(e.ID) && validExitTag(e.Tag) {
			sub := subExit{Exit: Exit{ID: e.ID, Tag: e.Tag, Name: e.Name, Balancer: true}, URL: e.Source.URL, Hours: max(e.Source.Hours, 1)}
			if sub.URL == "" {
				sub.group, sub.ordered = groupMembers(e.Source.Tags), e.Source.Ordered
			}
			out = append(out, sub)
		}
	}
	return out
}

// checkExitEntries refuses a subscription or group that was written by hand in a way subs
// would pass over without a word.
func checkExitEntries(template string) error {
	if !strings.Contains(template, `"exits"`) {
		return nil
	}
	var source exitSource
	if err := json.Unmarshal([]byte(template), &source); err != nil {
		return common.NewError("exits:", err)
	}
	ids := map[string]int{}
	tags, groups := map[string]bool{}, map[string]bool{}
	for _, e := range source.Exits {
		ids[e.ID]++
		groups[e.Tag] = groups[e.Tag] || e.Source.URL == "" && e.Source.Tags != nil
	}
	for _, o := range source.Outbounds {
		tags[o.Tag] = true
	}
	for _, e := range source.Exits {
		if e.Source.URL == "" && e.Source.Tags == nil {
			continue
		}
		switch {
		case !validExitTag(e.Tag):
			return common.NewErrorf("exits: %q is not a usable tag: 1 to 64 bytes, without / and ~", e.Tag)
		case tags[e.Tag]:
			return common.NewErrorf("exits: the tag %q is used twice", e.Tag)
		case !destination.ValidID(e.ID):
			return common.NewErrorf("exits: %q needs an id of 8 hex digits in small letters; the page Advanced makes one when it is left out", e.Tag)
		case ids[e.ID] > 1:
			return common.NewErrorf("exits: the id %s of %q is used twice, leave it out in the new one", e.ID, e.Tag)
		case e.Source.URL == "" && len(groupMembers(e.Source.Tags)) == 0:
			return common.NewErrorf("exits: the group %q has no members", e.Tag)
		case e.Source.URL == "" && slices.ContainsFunc(e.Source.Tags, func(t string) bool { return groups[t] }):
			return common.NewErrorf("exits: the group %q holds another group, which is not possible", e.Tag)
		}
		tags[e.Tag] = true
	}
	return nil
}

func validExitTag(tag string) bool {
	return tag != "" && !strings.ContainsAny(tag, "/~") && len(tag) <= 64
}

func exitMembers(state model.ExitState) (members []model.ExitMember) {
	_ = json.Unmarshal([]byte(state.Members), &members)
	return members
}

// exitStates reads what is stored about exits, and with it finds the outbounds behind the
// subscriptions in groups.
func exitStates(subs []subExit) (map[string]model.ExitState, error) {
	ids := make([]string, len(subs))
	for i, sub := range subs {
		ids[i] = sub.stateID()
	}
	var rows []model.ExitState
	if err := database.GetDB().Where("id IN ?", ids).Find(&rows).Error; err != nil {
		return nil, err
	}
	states := make(map[string]model.ExitState, len(rows))
	for _, row := range rows {
		id, _, _ := strings.Cut(row.ID, "/")
		states[id] = row
	}
	linkSubs(subs, states)
	return states, nil
}

func linkSubs(subs []subExit, states map[string]model.ExitState) {
	for i := range subs {
		subs[i].via = map[string]subVia{}
		for _, m := range subs[i].group {
			if at := slices.IndexFunc(subs, func(e subExit) bool { return e.URL != "" && e.Tag == m.Name }); at >= 0 {
				key, outbound := subs[at].using(states[subs[at].ID])
				subs[i].via[m.Name] = subVia{subs[at].ID, key, outbound}
			}
		}
	}
}

// inUse is the member an exit sends its traffic to: the choice, or the first one while
// nothing was measured.
func inUse(state model.ExitState, members []model.ExitMember) string {
	if slices.ContainsFunc(members, func(m model.ExitMember) bool { return m.Key == state.Choice }) {
		return state.Choice
	}
	if len(members) > 0 {
		return members[0].Key
	}
	return ""
}

// addSubExits puts the members of the subscriptions into a config and points the balancer
// of each exit at the member in use. An exit without members blocks.
func addSubExits(cfg *xray.Config, subs []subExit, states map[string]model.ExitState) error {
	if len(subs) == 0 {
		return nil
	}
	routing, err := routingMap(cfg.RouterConfig)
	if err != nil {
		return err
	}
	var outbounds []json.RawMessage
	if err := json.Unmarshal(cfg.OutboundConfigs, &outbounds); err != nil {
		return err
	}
	balancers, _ := routing["balancers"].([]any)
	for _, sub := range subs {
		outbounds = slices.DeleteFunc(outbounds, func(raw json.RawMessage) bool {
			var o exitOutbound
			_ = json.Unmarshal(raw, &o)
			key, member := strings.CutPrefix(o.Tag, sub.Tag+"/")
			return member && destination.ValidID(key)
		})
		var members []model.ExitMember
		target := exitBlock // rules of a group name their outbound themselves
		if sub.URL != "" {
			members = sub.members(states[sub.ID])
			_, target = sub.using(states[sub.ID])
		}
		for _, m := range members {
			outbound := maps.Clone(m.Outbound)
			outbound["tag"] = sub.outbound(m)
			raw, err := json.Marshal([]any{outbound})
			if err != nil {
				return err
			}
			var built []json.RawMessage
			if err := json.Unmarshal(xraycompat.Outbounds(raw), &built); err != nil {
				return err
			}
			outbounds = append(outbounds, built...)
		}
		balancer := map[string]any{"tag": sub.Tag, "selector": []string{target}}
		i := slices.IndexFunc(balancers, func(b any) bool {
			known, _ := b.(map[string]any)
			return known["tag"] == sub.Tag
		})
		if i >= 0 {
			balancers[i] = balancer
		} else {
			balancers = append(balancers, balancer)
		}
	}
	routing["balancers"] = balancers
	outbounds = withExitBlock(outbounds)
	if cfg.RouterConfig, err = json.Marshal(routing); err != nil {
		return err
	}
	cfg.OutboundConfigs, err = json.Marshal(outbounds)
	return err
}

func withExitBlock(outbounds []json.RawMessage) []json.RawMessage {
	for _, raw := range outbounds {
		var o exitOutbound
		if json.Unmarshal(raw, &o) == nil && o.Tag == exitBlock {
			return outbounds
		}
	}
	return append(outbounds, json.RawMessage(`{"tag":"`+exitBlock+`","protocol":"blackhole","settings":{}}`))
}

// readMembers turns links into members. What the core would not start with, or what points
// into a private network, is left out and counted.
func readMembers(links []string) (members []model.ExitMember, skipped int) {
	seen := map[string]bool{}
	names := map[string][]string{}
	for _, link := range links {
		outbound, name, err := sharelink.Outbound(link)
		if err != nil || len(members) == exitMaxMembers || !memberAllowed(outbound) {
			skipped++
			continue
		}
		key := memberKey(outbound)
		raw, err := json.Marshal(outbound)
		if err != nil || seen[key] || xray.CheckOutbound(raw) != nil {
			skipped++
			continue
		}
		seen[key] = true
		_, names[key] = memberHosts(outbound)
		members = append(members, model.ExitMember{Key: key, Name: name, Outbound: outbound})
	}
	private := privateNames(slices.Concat(slices.Collect(maps.Values(names))...))
	good := startable(slices.DeleteFunc(members, func(m model.ExitMember) bool {
		return slices.ContainsFunc(names[m.Key], func(name string) bool { return private[name] })
	}))
	return good, skipped + len(seen) - len(good)
}

// startable leaves out what the core refuses only when it starts, by asking the core itself:
// one such member would keep everything else from starting.
func startable(members []model.ExitMember) []model.ExitMember {
	list := make([]any, len(members))
	for i, m := range members {
		list[i] = m.Outbound
	}
	raw, err := json.Marshal(list)
	if err == nil && len(members) > 0 {
		err = xray.Validate(&xray.Config{OutboundConfigs: xraycompat.Outbounds(raw)})
	}
	if err == nil {
		return members
	}
	if len(members) == 1 {
		return nil
	}
	half := len(members) / 2
	return append(slices.Clone(startable(members[:half])), startable(members[half:])...)
}

// privateNames looks up all names at once and tells which lead into a private network. A
// name without an answer is no danger, and may have one later.
func privateNames(names []string) map[string]bool {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	var wg sync.WaitGroup
	var found sync.Mutex
	private := map[string]bool{}
	slices.Sort(names)
	for _, name := range slices.Compact(names) {
		wg.Go(func() {
			ips, _ := net.DefaultResolver.LookupIP(ctx, "ip", name)
			if slices.ContainsFunc(ips, blockedMember) {
				found.Lock()
				defer found.Unlock()
				private[name] = true
			}
		})
	}
	wg.Wait()
	return private
}

// memberAllowed also cleans the outbound: the other server may choose how to reach it,
// not run scripts, read files or use other outbounds here.
func memberAllowed(outbound map[string]any) bool {
	var clean func(any)
	clean = func(value any) {
		switch v := value.(type) {
		case map[string]any:
			for _, key := range []string{"reverse", "sockopt", "script", "certificates", "masterKeyLog", "proxySettings", "sendThrough"} {
				delete(v, key)
			}
			for _, item := range v {
				clean(item)
			}
		case []any:
			for _, item := range v {
				clean(item)
			}
		}
	}
	clean(outbound)
	if slices.Contains([]any{"wireguard", "freedom", "blackhole", "dns", "loopback"}, outbound["protocol"]) {
		return false
	}
	ips, names := memberHosts(outbound)
	return memberAddress(outbound) != "" && !slices.ContainsFunc(ips, blockedMember) &&
		!slices.ContainsFunc(names, func(name string) bool { return strings.EqualFold(strings.TrimSuffix(name, "."), "localhost") })
}

// memberHosts collects everything in an outbound that it could connect to: the server, a
// second one for downloads, and addresses inside other settings such as a DNS server.
func memberHosts(value any) (ips []net.IP, names []string) {
	add := func(host string, name bool) {
		bare := strings.Trim(host, "[]")
		if prefix, err := netip.ParsePrefix(bare); err == nil {
			if addr := prefix.Masked().Addr(); prefixTooWide(prefix) {
				ips = append(ips, net.IPv4zero)
			} else {
				ips = append(ips, addr.AsSlice())
			}
		} else if ip, err := netip.ParseAddr(bare); err == nil {
			ips = append(ips, ip.AsSlice())
		} else if name && host != "" {
			names = append(names, host)
		}
	}
	var walk func(key string, value any)
	walk = func(key string, value any) {
		switch v := value.(type) {
		case string:
			_, rest, isURL := strings.Cut(v, "://")
			if isURL {
				if v = rest; strings.ContainsAny(v, "/?#") {
					v = v[:strings.IndexAny(v, "/?#")]
				}
				v = v[strings.LastIndexByte(v, '@')+1:]
			}
			if host, port, err := net.SplitHostPort(v); err == nil && strings.Trim(port, "0123456789") == "" {
				v = host
			}
			add(v, isURL || strings.EqualFold(key, "address"))
		case map[string]any:
			for key, item := range v {
				if key == "warp" { // its address is the one inside the tunnel
					continue
				}
				walk(key, item)
			}
		case []any:
			for _, item := range v {
				walk(key, item)
			}
		}
	}
	walk("", value)
	return ips, names
}

// prefixTooWide: its first address does not tell whether private ones follow. The smallest
// private range is a /16, or a /48 in IPv6, where two ranges also hold all of IPv4.
func prefixTooWide(prefix netip.Prefix) bool {
	if prefix.Addr().Is4() {
		return prefix.Bits() < 16
	}
	return prefix.Bits() < 48 || prefix.Overlaps(netip.MustParsePrefix("::/32")) || prefix.Overlaps(netip.MustParsePrefix("64:ff9b::/32"))
}

// blockedMember is replaced in tests, which have no public servers.
var blockedMember = isBlockedIP

func memberAddress(outbound map[string]any) string {
	settings, _ := outbound["settings"].(map[string]any)
	if address, _ := settings["address"].(string); address != "" {
		return address
	}
	for _, key := range []string{"vnext", "servers"} {
		if list, _ := settings[key].([]any); len(list) > 0 {
			server, _ := list[0].(map[string]any)
			address, _ := server["address"].(string)
			return address
		}
	}
	return ""
}

// memberKey names a member by how it connects. A new credential for the same connection
// keeps the key, and with it the measurements and the choice.
func memberKey(outbound map[string]any) string {
	var strip func(any) any
	strip = func(value any) any {
		switch v := value.(type) {
		case map[string]any:
			out := map[string]any{}
			for key, item := range v {
				if !slices.Contains([]string{"id", "password", "pass", "user", "auth", "email", "tag"}, key) {
					out[key] = strip(item)
				}
			}
			return out
		case []any:
			out := make([]any, len(v))
			for i, item := range v {
				out[i] = strip(item)
			}
			return out
		}
		return value
	}
	raw, _ := json.Marshal(strip(outbound))
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:4])
}

func (s *XrayService) subExits() ([]subExit, error) {
	template, err := s.settingService.GetXrayConfigTemplate()
	if err != nil {
		return nil, err
	}
	var source exitSource
	if !strings.Contains(template, `"exits"`) {
		return nil, nil
	}
	if err := json.Unmarshal([]byte(template), &source); err != nil {
		return nil, err
	}
	return source.subs(), nil
}

var exitRefresh sync.Mutex

// RefreshExits downloads the subscriptions that are due.
func (s *XrayService) RefreshExits() {
	subs, err := s.subExits()
	if err != nil || len(subs) == 0 {
		return
	}
	states, err := exitStates(subs)
	if err != nil {
		return
	}
	var applied []subExit
	if core := currentCore(); core != nil && core.IsRunning() && core.GetConfig() != nil {
		applied = appliedSubs(core.GetConfig())
	}
	forgetExits(slices.Concat(subs, applied)) // the core goes on with one whose deletion is not applied
	changed := false
	for _, sub := range subs {
		if sub.URL == "" {
			continue
		}
		state, now := states[sub.ID], time.Now()
		due := time.Unix(state.Fetched, 0).Add(time.Duration(sub.Hours) * time.Hour)
		if retry := time.Unix(state.Tried, 0).Add(exitRetry); state.Error != "" && retry.After(due) {
			due = retry
		}
		if state.Source != sub.URL || now.After(due) {
			ok, err := s.refreshExit(sub.ID)
			if err != nil {
				logger.Warningf("subscription of exit %s: %v", sub.Tag, err)
			}
			changed = changed || ok
		}
	}
	if changed {
		s.SyncExits()
	}
}

// RefreshExit downloads one subscription now.
func (s *XrayService) RefreshExit(id string) error {
	changed, err := s.refreshExit(id)
	if changed {
		s.SyncExits()
	}
	return err
}

// refreshExit keeps the last good answer when the new one is broken or empty.
func (s *XrayService) refreshExit(id string) (changed bool, err error) {
	exitRefresh.Lock()
	defer exitRefresh.Unlock()
	// read here: the address may have changed while another download held the lock
	subs, err := s.subExits()
	if err != nil {
		return false, err
	}
	i := slices.IndexFunc(subs, func(e subExit) bool { return e.ID == id && e.URL != "" })
	if i < 0 {
		return false, common.NewError("save this exit first")
	}
	sub := subs[i]
	db := database.GetDB()
	var state model.ExitState
	if err := db.Where("id = ?", sub.stateID()).Limit(1).Find(&state).Error; err != nil {
		return false, err
	}
	fresh := state.Source != sub.URL
	if fresh {
		state = model.ExitState{ID: sub.stateID(), Source: sub.URL}
	}
	state.Tried = time.Now().Unix()
	links, err := FetchShareLinks(sub.URL)
	var members []model.ExitMember
	if err != nil {
		// the error may repeat the address, which is a secret
		err = errExitDownload
	} else if members, state.Skipped = readMembers(links); len(members) == 0 {
		err = errors.New("the subscription has no configuration that can be used here")
	}
	if err != nil {
		state.Error = err.Error()
	} else {
		raw, e := json.Marshal(members)
		if e != nil {
			return false, e
		}
		changed = state.Members != string(raw)
		state.Members, state.Fetched, state.Error = string(raw), state.Tried, ""
	}
	lock.Lock() // moveExit writes the choice of every address of an exit
	defer lock.Unlock()
	if fresh {
		// the choice stays when the new address has the same configuration
		var old model.ExitState
		if err := db.Where("id LIKE ?", sub.ID+"/%").Order("fetched DESC").Limit(1).Find(&old).Error; err != nil {
			return false, err
		}
		state.Choice, state.Pinned = old.Choice, old.Pinned
	}
	// the choice belongs to the selector: only write what a refresh owns
	failed := db.Clauses(clause.OnConflict{Columns: []clause.Column{{Name: "id"}},
		DoUpdates: clause.AssignmentColumns([]string{"source", "members", "skipped", "fetched", "tried", "error"})}).Create(&state).Error
	if len(members) > 0 && failed == nil {
		// Without a stored choice the order of the answer would decide, and change it. A pin
		// ends with its member.
		keys := make([]string, len(members))
		for i, m := range members {
			keys[i] = m.Key
		}
		failed = db.Model(&model.ExitState{}).Where("id = ? AND choice NOT IN ?", state.ID, keys).
			Updates(map[string]any{"choice": cmp.Or(bestMeasured(sub.ID, keys), keys[0]), "pinned": false}).Error
	}
	return changed, errors.Join(err, failed)
}

// forgetExits drops what is known about exits that are gone.
func forgetExits(subs []subExit) {
	ids, rows := []string{""}, []string{""}
	for _, sub := range subs {
		ids, rows = append(ids, sub.ID), append(rows, sub.stateID())
	}
	if err := database.GetDB().Where("id NOT IN ?", rows).Delete(&model.ExitState{}).Error; err != nil {
		logger.Warning("exits:", err)
	}
	exitWatcher.Lock()
	defer exitWatcher.Unlock()
	maps.DeleteFunc(exitWatcher.selectors, func(id string, _ *exitSelector) bool { return !slices.Contains(ids, id) })
	maps.DeleteFunc(exitWatcher.rounds, func(id string, _ time.Time) bool { return !slices.Contains(ids, id) })
}

// ExitMemberInfo is a member as the page shows it, without credentials.
type ExitMemberInfo struct {
	Key      string `json:"key"`
	Name     string `json:"name"`
	Protocol string `json:"protocol"`
	Address  string `json:"address"`
	Network  string `json:"network"`
	Security string `json:"security"`
	Active   bool   `json:"active"`

	Measured bool    `json:"measured"`
	Alive    bool    `json:"alive"`
	Ms       int     `json:"ms"`
	Loss     int     `json:"loss"` // percent of the last looks
	Mbps     float64 `json:"mbps"` // 0 before the first speed test
}

type ExitSubInfo struct {
	ID      string           `json:"id"`
	Tag     string           `json:"tag"`
	Group   bool             `json:"group"` // of outbounds: the name of a member is the tag of its outbound
	Fetched int64            `json:"fetched"`
	Skipped int              `json:"skipped"` // links of the last answer that cannot be used here
	Error   string           `json:"error"`
	Pinned  bool             `json:"pinned"`
	Members []ExitMemberInfo `json:"members"`
}

func (i *ExitMemberInfo) measure(exit string) {
	exitWatcher.Lock()
	defer exitWatcher.Unlock()
	selector := exitWatcher.selectors[exit]
	if selector == nil || selector.members[i.Key] == nil || len(selector.members[i.Key].samples) == 0 {
		return
	}
	m := selector.members[i.Key]
	loss, median, _ := m.quality()
	i.Measured, i.Alive, i.Ms, i.Loss, i.Mbps = true, m.alive(time.Now()), int(median), int(loss*100+0.5), math.Round(m.mbps*10)/10
}

// ExitTestMeter is the daily allowance of speed tests and what is used of it, in MB.
func (s *XrayService) ExitTestMeter() (used, limit int) {
	limit, _ = s.settingService.GetExitTestDailyMB()
	exitWatcher.Lock()
	defer exitWatcher.Unlock()
	_ = s.loadSpeedMeter()
	return int(exitWatcher.speedUsed >> 20), limit
}

// ExitSubs lists the saved subscription exits with their members.
func (s *XrayService) ExitSubs() ([]ExitSubInfo, error) {
	subs, err := s.subExits()
	if err != nil {
		return nil, err
	}
	states, err := exitStates(subs)
	if err != nil {
		return nil, err
	}
	out := []ExitSubInfo{}
	for _, sub := range subs {
		state := states[sub.ID]
		if state.Source != sub.URL {
			state = model.ExitState{}
		}
		members := sub.members(state)
		info := ExitSubInfo{ID: sub.ID, Tag: sub.Tag, Group: sub.URL == "", Fetched: state.Fetched, Skipped: state.Skipped, Error: state.Error, Members: []ExitMemberInfo{}}
		active := inUse(state, members)
		info.Pinned = state.Pinned && active == state.Choice
		for _, m := range members {
			stream, _ := m.Outbound["streamSettings"].(map[string]any)
			protocol, _ := m.Outbound["protocol"].(string)
			network, _ := stream["network"].(string)
			security, _ := stream["security"].(string)
			row := ExitMemberInfo{Key: m.Key, Name: m.Name, Protocol: protocol, Address: memberAddress(m.Outbound), Network: network, Security: security, Active: m.Key == active}
			row.measure(sub.ID)
			info.Members = append(info.Members, row)
		}
		out = append(out, info)
	}
	return out, nil
}

// ExitUsers tells who would lose an exit when it goes.
type ExitUsers struct {
	Count   int      `json:"count"`
	Clients []string `json:"clients"` // the first few
}

// ExitUsers counts the clients that have an exit ticked or in their Geo list, by exit id.
func (s *XrayService) ExitUsers() (map[string]*ExitUsers, error) {
	inbounds, err := s.inboundService.GetAllInbounds()
	if err != nil {
		return nil, err
	}
	out := map[string]*ExitUsers{}
	for _, inbound := range inbounds {
		clients, err := s.inboundService.GetClients(inbound)
		if err != nil {
			continue
		}
		for _, client := range clients {
			ids := destination.IDs(client.Exits)
			for _, geo := range client.Geo {
				if destination.ValidID(geo.Exit) {
					ids = append(ids, geo.Exit)
				}
			}
			slices.Sort(ids)
			for _, id := range slices.Compact(ids) {
				if out[id] == nil {
					out[id] = &ExitUsers{}
				}
				if out[id].Count++; len(out[id].Clients) < 5 {
					out[id].Clients = append(out[id].Clients, client.Email)
				}
			}
		}
	}
	return out, nil
}

// CheckExitLink downloads a subscription once, without keeping it.
func (s *XrayService) CheckExitLink(address string) (usable, skipped int, err error) {
	links, err := FetchShareLinks(address)
	if err != nil {
		return 0, 0, errExitDownload
	}
	members, skipped := readMembers(links)
	return len(members), skipped, nil
}

var errExitDownload = errors.New("the subscription could not be downloaded")

// ChooseExit pins an exit to a member. An empty key gives the choice back to the panel.
func (s *XrayService) ChooseExit(id, key string) error {
	_, err := s.moveExit(id, key, "", true)
	return err
}

// moveExit moves an exit to a member. The panel itself passes the member it decided about:
// nothing happens when the admin pinned one or the choice changed in the meantime.
func (s *XrayService) moveExit(id, key, from string, pin bool) (moved bool, err error) {
	lock.Lock()
	defer lock.Unlock()
	subs, err := s.subExits()
	if err != nil {
		return false, err
	}
	if s.IsXrayRunning() {
		applied := appliedSubs(p.GetConfig())
		if !pin || slices.ContainsFunc(applied, func(e subExit) bool { return e.ID == id }) {
			subs = applied
		}
	}
	i := slices.IndexFunc(subs, func(e subExit) bool { return e.ID == id })
	if i < 0 {
		return false, common.NewError("unknown exit")
	}
	db := database.GetDB()
	var state model.ExitState
	if err := db.FirstOrCreate(&state, model.ExitState{ID: subs[i].stateID()}).Error; err != nil {
		return false, err
	}
	// also for an address that waits to be applied, or the next apply would undo it
	rows := db.Model(&model.ExitState{}).Where("id = ? OR id LIKE ?", id, id+"/%")
	if key == "" {
		return false, rows.Update("pinned", false).Error
	}
	members := subs[i].members(state)
	if !slices.ContainsFunc(members, func(m model.ExitMember) bool { return m.Key == key }) {
		return false, common.NewError("this configuration is not part of the exit as it runs now, apply the saved changes first")
	}
	if current := inUse(state, members); !pin && (current != from || state.Pinned && state.Choice == current) {
		return false, nil
	}
	if err := rows.Updates(map[string]any{"choice": key, "pinned": pin}).Error; err != nil {
		return false, err
	}
	if key == from {
		return false, nil // only stored: it is in use already
	}
	if !s.IsXrayRunning() {
		return true, nil
	}
	if subs[i].URL != "" {
		err = s.switchExit(subs[i].Tag, key)
	}
	if err == nil && (subs[i].URL == "" || slices.ContainsFunc(subs, func(e subExit) bool {
		return slices.ContainsFunc(e.group, func(m model.ExitMember) bool { return m.Name == subs[i].Tag })
	})) {
		err = s.syncExits()
	}
	if err != nil {
		s.SetToNeedRestart() // the choice is stored, a new start uses it
	}
	return err == nil, err
}

// switchExit moves the balancer of the running core. New connections follow at once, open
// ones stay. The snapshot changes too, so the next rule change or start keeps the choice.
func (s *XrayService) switchExit(tag, key string) error {
	running := p.GetConfig()
	target := tag + "/" + key
	if !bytes.Contains(running.OutboundConfigs, []byte(`"`+target+`"`)) {
		return nil // not applied yet: the next build has it
	}
	routing, err := routingMap(running.RouterConfig)
	if err != nil {
		return err
	}
	balancers, _ := routing["balancers"].([]any)
	i := slices.IndexFunc(balancers, func(b any) bool {
		known, _ := b.(map[string]any)
		return known["tag"] == tag
	})
	if i < 0 {
		return nil
	}
	now, _ := json.Marshal(balancers[i].(map[string]any)["selector"])
	if string(now) == `["`+target+`"]` {
		return nil
	}
	balancers[i].(map[string]any)["selector"] = []string{target}
	api := xray.XrayAPI{}
	if err := api.Init(p.GetAPIPort()); err != nil {
		return err
	}
	defer api.Close()
	if err := api.OverrideBalancer(tag, target); err != nil {
		return err
	}
	applied := *running
	if applied.RouterConfig, err = json.Marshal(routing); err != nil {
		return err
	}
	return p.Applied(&applied)
}
