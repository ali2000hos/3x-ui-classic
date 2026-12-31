package service

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net"
	"net/netip"
	"reflect"
	"regexp"
	"slices"
	"strings"

	"github.com/mhsanaei/3x-ui/v2/config"
	"github.com/mhsanaei/3x-ui/v2/database"
	"github.com/mhsanaei/3x-ui/v2/database/model"
	"github.com/mhsanaei/3x-ui/v2/logger"
	"github.com/mhsanaei/3x-ui/v2/util/common"
	"github.com/mhsanaei/3x-ui/v2/util/destination"
	"github.com/mhsanaei/3x-ui/v2/util/json_util"
	"github.com/mhsanaei/3x-ui/v2/xray"
)

// Everything the panel adds for exits carries this prefix in its tag or ruleTag. It is
// built with the config and never stored.
const (
	exitPrefix = "~panel-exit"
	exitBlock  = "~panel-exit-block"
	exitLast   = "~panel-exit-none" // the last generated rule, blocks what is left

	// rules of the server-wide list are ordinary routing rules of the template whose
	// ruleTag starts like this, so an older panel runs them too
	geoPrefix = "~geo"
)

// exitUse is what the clients need from the routing of the core.
type exitUse struct {
	ticked  []string  // exit ids, also of disabled clients: enabling one changes no rule
	clients []string  // who has destinations or a Geo list
	geo     []geoUser // clients with a Geo list of their own
	portals []string  // tags of all reverse portals
}

type geoUser struct {
	emails []string
	rules  []model.GeoRule
}

func (u *exitUse) empty() bool { return len(u.ticked) == 0 && len(u.geo) == 0 }

// Exit is a way out of the server that clients can be given: an outbound, a balancer or
// the portal of a reverse tunnel.
type Exit struct {
	ID       string `json:"id"`
	Tag      string `json:"tag"`
	Name     string `json:"name"`
	Balancer bool   `json:"balancer"`
	Protocol string `json:"protocol"` // empty for balancers, "reverse" for portals
}

type exitOutbound struct {
	Tag, Protocol string
	Settings      struct{ Reverse json.RawMessage }
}

type exitBalancer struct {
	Tag, FallbackTag string
	Selector         selectorList
	Strategy         struct{ Type string }
}

// selectorList is a list the core also accepts as one comma-separated string.
type selectorList []string

func (l *selectorList) UnmarshalJSON(raw []byte) error {
	var text string
	if json.Unmarshal(raw, &text) == nil {
		*l = strings.Split(text, ",")
		return nil
	}
	return json.Unmarshal(raw, (*[]string)(l))
}

// exitSource is the part of a template or a finished config the exits come from.
type exitSource struct {
	Outbounds []exitOutbound
	Routing   struct{ Balancers []exitBalancer }
	// entries only exist for exits that were renamed or got a name of their own
	// and for those that are fed by a subscription
	Exits []struct {
		ID, Tag, Name string
		Source        struct {
			URL     string
			Hours   int
			Tags    []string // or a group: outbounds and portals
			Ordered bool     // the first of them that works, instead of the best
		}
	}
}

// exits lists the ways out. An id follows from the tag, unless an entry fixes it.
func (s *exitSource) exits(portals []string) []Exit {
	names, taken := map[string]Exit{}, map[string]bool{}
	for _, e := range s.Exits {
		if destination.ValidID(e.ID) && e.Tag != "" && !taken[e.ID] {
			names[e.Tag], taken[e.ID] = Exit{ID: e.ID, Name: e.Name}, true
		}
	}
	var out []Exit
	add := func(e Exit) {
		if e.Tag == "" || strings.HasPrefix(e.Tag, "~") || slices.ContainsFunc(out, func(o Exit) bool { return o.Tag == e.Tag }) {
			return
		}
		known, ok := names[e.Tag]
		if !ok {
			// a renamed exit keeps its id, so a new one under the old tag needs another
			known.ID = destination.ID(e.Tag)
			for n := 2; taken[known.ID]; n++ {
				known.ID = destination.ID(fmt.Sprintf("%s\x00%d", e.Tag, n))
			}
			taken[known.ID] = true
		}
		e.ID, e.Name = known.ID, known.Name
		if e.Name == "" {
			e.Name = e.Tag
		}
		out = append(out, e)
	}
	for _, o := range s.Outbounds {
		bridge := len(o.Settings.Reverse) > 0 && string(o.Settings.Reverse) != "null"
		if !bridge && !slices.Contains([]string{"", "blackhole", "dns", "loopback"}, o.Protocol) {
			add(Exit{Tag: o.Tag, Protocol: o.Protocol})
		}
	}
	for _, b := range s.Routing.Balancers {
		add(Exit{Tag: b.Tag, Balancer: true})
	}
	for _, tag := range portals {
		add(Exit{Tag: tag, Protocol: "reverse"})
	}
	return out
}

// addresses of tunnels and bridges are not ways out of the server
var virtualInterfaces = []string{"docker", "br-", "veth", "virbr", "cni", "podman", "xui-", "wg", "tun", "tap", "tailscale"}

// ServerAddresses lists the addresses traffic can leave this server from. Behind NAT, as with
// most clouds, they are the private ones: the public address is not on the server itself.
func ServerAddresses() (out []string) {
	interfaces, _ := net.Interfaces()
	for _, i := range interfaces {
		if i.Flags&net.FlagUp == 0 || slices.ContainsFunc(virtualInterfaces, func(name string) bool { return strings.HasPrefix(i.Name, name) }) {
			continue
		}
		addresses, _ := i.Addrs()
		for _, a := range addresses {
			if prefix, err := netip.ParsePrefix(a.String()); err == nil && usableAddress(prefix.Addr()) {
				out = append(out, prefix.Addr().String())
			}
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// usableAddress: a private IPv6 address leads nowhere, a private IPv4 one is often behind NAT.
func usableAddress(a netip.Addr) bool {
	return a.IsGlobalUnicast() && !(a.Is6() && a.IsPrivate())
}

func portalTags(clients []model.Client) (tags []string) {
	for _, client := range clients {
		if client.Reverse != nil && client.Reverse.Tag != "" {
			tags = append(tags, client.Reverse.Tag)
		}
	}
	return tags
}

// Exits lists the ways out that clients can be given.
func (s *XrayService) Exits() ([]Exit, error) {
	template, err := s.settingService.GetXrayConfigTemplate()
	if err != nil {
		return nil, err
	}
	inbounds, err := s.inboundService.GetAllInbounds()
	if err != nil {
		return nil, err
	}
	var source exitSource
	if err := json.Unmarshal([]byte(template), &source); err != nil {
		return nil, err
	}
	return source.exits(s.exitUse(inbounds).portals), nil
}

func (s *XrayService) exitUse(inbounds []*model.Inbound) *exitUse {
	use, lists := &exitUse{}, map[string]int{}
	for _, inbound := range inbounds {
		clients, err := s.inboundService.GetClients(inbound)
		if err != nil {
			continue
		}
		use.portals = append(use.portals, portalTags(clients)...)
		if !destination.Supported(string(inbound.Protocol)) {
			continue
		}
		for _, client := range clients {
			if client.Reverse != nil || client.Email == "" {
				continue
			}
			ids := destination.IDs(client.Exits)
			use.ticked = append(use.ticked, ids...)
			if len(ids)+len(client.Geo) > 0 && !slices.Contains(use.clients, client.Email) {
				use.clients = append(use.clients, client.Email)
			}
			if len(client.Geo) == 0 {
				continue
			}
			// clients with the same list share its rules
			key, _ := json.Marshal(client.Geo)
			i, known := lists[string(key)]
			if !known {
				i = len(use.geo)
				lists[string(key)] = i
				use.geo = append(use.geo, geoUser{rules: client.Geo})
			}
			use.geo[i].emails = append(use.geo[i].emails, client.Email)
		}
	}
	slices.Sort(use.ticked)
	use.ticked = slices.Compact(use.ticked)
	return use
}

// geoRules turns the places of one entry into routing rules. The core wants names and
// addresses in rules of their own, one rule with both would need both to match.
func geoRules(match []string) (rules []map[string]any) {
	var domains, ips []string
	for _, item := range match {
		item = strings.TrimSpace(item)
		_, network := netip.ParsePrefix(item)
		_, address := netip.ParseAddr(item)
		switch prefix, _, has := strings.Cut(item, ":"); {
		case item == "":
		case network == nil || address == nil || prefix == "geoip" || prefix == "ext-ip":
			ips = append(ips, strings.Replace(item, "ext-ip:", "ext:", 1))
		case has:
			domains = append(domains, item)
		default:
			domains = append(domains, "domain:"+item) // the name and all below it
		}
	}
	if len(domains) > 0 {
		rules = append(rules, map[string]any{"domain": domains})
	}
	if len(ips) > 0 {
		rules = append(rules, map[string]any{"ip": ips})
	}
	return rules
}

// checkGeo refuses lists the core would not start with, such as an unknown category.
func checkGeo(lists ...[]model.GeoRule) error {
	var rules []map[string]any
	for _, list := range lists {
		if len(list) > 50 {
			return common.NewError("too many Geo rules for one client: at most 50")
		}
		for _, geo := range list {
			if geo.Exit != "block" && !destination.ValidID(geo.Exit) {
				return common.NewError("a Geo rule needs a way out")
			}
			built := geoRules(geo.Match)
			if len(built) == 0 {
				return common.NewError("a Geo rule needs at least one country, category, domain or address")
			}
			for _, rule := range built {
				rule["type"], rule["outboundTag"] = "field", "direct"
				rules = append(rules, rule)
			}
		}
	}
	if len(rules) == 0 {
		return nil
	}
	raw, err := json.Marshal(map[string]any{"rules": rules})
	if err != nil {
		return err
	}
	return xray.CheckRouting(raw)
}

// checkServerGeo does the same for the server-wide list. Rules written by hand stay as free
// as they always were.
func checkServerGeo(raw json_util.RawMessage) error {
	routing, err := routingMap(raw)
	if err != nil {
		return common.NewError("xray template config invalid:", err)
	}
	rules, _ := routing["rules"].([]any)
	for _, r := range rules {
		rule, _ := r.(map[string]any)
		if tag, _ := rule["ruleTag"].(string); !strings.HasPrefix(tag, geoPrefix) || rule["enabled"] == false {
			continue
		}
		one, err := json.Marshal(map[string]any{"rules": []any{withoutMissingFiles(rule)}})
		if err != nil {
			return err
		}
		if err := xray.CheckRouting(one); err != nil {
			return common.NewError("xray refuses a Geo rule:", err)
		}
	}
	return nil
}

// withoutMissingFiles leaves out the Geo files that the next restart downloads.
func withoutMissingFiles(rule map[string]any) map[string]any {
	raw, _ := json.Marshal(rule)
	missing := missingGeofiles(raw, config.GetBinFolderPath())
	rule = maps.Clone(rule)
	for _, key := range []string{"domain", "ip"} {
		list, ok := rule[key].([]any)
		if !ok {
			continue
		}
		rule[key] = slices.DeleteFunc(slices.Clone(list), func(place any) bool {
			text, _ := place.(string)
			return slices.ContainsFunc(missing, func(file string) bool { return strings.Contains(text, file) })
		})
	}
	if rule["network"] == nil {
		rule["network"] = "tcp,udp" // so that a rule with nothing left still has a condition
	}
	return rule
}

// routingMap decodes a routing section, also an absent or null one.
func routingMap(raw json_util.RawMessage) (map[string]any, error) {
	routing := map[string]any{}
	if len(raw) == 0 {
		return routing, nil
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	if err := d.Decode(&routing); err != nil {
		return nil, err
	}
	if routing == nil {
		routing = map[string]any{}
	}
	return routing, nil
}

// injectExits adds the rules that send destination users where the admin allowed. They
// only match those users, so everyone else keeps the rules and the order of the template.
// A destination that is gone is blocked: it must never leave through another way.
func injectExits(cfg *xray.Config, use *exitUse, exits []Exit) error {
	if use.empty() {
		return nil
	}
	routing, err := routingMap(cfg.RouterConfig)
	if err != nil {
		return err
	}
	var outbounds []json.RawMessage
	if err := json.Unmarshal(cfg.OutboundConfigs, &outbounds); err != nil || len(outbounds) == 0 {
		return errors.New("destinations need a default Xray outbound")
	}
	var tags []string
	blocks := map[string]bool{}
	for _, raw := range outbounds {
		var o exitOutbound
		if json.Unmarshal(raw, &o) == nil {
			tags = append(tags, o.Tag)
			blocks[o.Tag] = o.Protocol == "blackhole"
		}
	}
	tags = append(tags, use.portals...)
	balancers := map[string]exitBalancer{}
	var section struct{ Balancers []exitBalancer }
	_ = json.Unmarshal(cfg.RouterConfig, &section)
	for _, b := range section.Balancers {
		balancers[b.Tag] = b
	}
	rules, _ := routing["rules"].([]any)

	var added []any
	add := func(name string, rule map[string]any) {
		rule["type"], rule["ruleTag"] = "field", exitPrefix+"-"+name
		added = append(added, rule)
	}
	// first outbound a balancer can pick; portals come last, they are only there while connected
	picks := func(b exitBalancer) string {
		i := slices.IndexFunc(tags, func(t string) bool {
			return slices.ContainsFunc(b.Selector, func(prefix string) bool { return prefix != "" && strings.HasPrefix(t, prefix) })
		})
		if i < 0 {
			return ""
		}
		return tags[i]
	}
	guarded := map[string]bool{}
	// to points a rule at an exit. One that is gone blocks. So does a balancer that has
	// nothing to pick: the core would use the default outbound.
	to := func(id string, rule map[string]any) map[string]any {
		rule["outboundTag"] = exitBlock
		tag := ""
		if i := slices.IndexFunc(exits, func(e Exit) bool { return e.ID == id }); i >= 0 {
			tag = exits[i].Tag
		}
		b, ok := balancers[tag]
		switch {
		case !ok && slices.Contains(tags, tag):
			rule["outboundTag"] = tag
		case ok && slices.Contains(use.portals, picks(b)):
			rule["outboundTag"] = picks(b)
		case ok && picks(b) != "":
			delete(rule, "outboundTag")
			rule["balancerTag"] = tag
			// these two pick nothing when no member is healthy. The core allows a fallback only
			// with an observatory, which they have.
			if kind := strings.ToLower(b.Strategy.Type); b.FallbackTag == "" && (kind == "leastping" || kind == "leastload") {
				guarded[tag] = true
				rule["balancerTag"] = exitPrefix + "-" + tag
			}
		}
		return rule
	}
	// The rules below jump the queue for these users. The ones of the admin that must still
	// come first are repeated for them: every block, and for destinations the Geo list.
	var geoClients []string
	for _, g := range use.geo {
		geoClients = append(geoClients, g.emails...)
	}
	repeat := func(name string, rule map[string]any, everyone, clients []string) {
		users := slices.Concat(everyone, clients)
		if own := ruleUsers(rule, use.clients); own != nil {
			users = nil
			for _, email := range own {
				users = append(users, destination.OfClient(email))
				if slices.Contains(clients, email) {
					users = append(users, email)
				}
			}
		}
		if len(users) == 0 {
			return
		}
		copied := maps.Clone(rule)
		copied["user"] = users
		add(fmt.Sprintf("%s-%d", name, len(added)), copied)
	}
	hasTag := func(rule map[string]any, prefix string) bool {
		tag, _ := rule["ruleTag"].(string)
		return strings.HasPrefix(tag, prefix)
	}
	for _, r := range rules {
		rule, _ := r.(map[string]any)
		// not those the panel makes for inbounds behind a VPN: an exit chosen for one client is
		// more specific than the VPN of the whole inbound
		if target, _ := rule["outboundTag"].(string); blocks[target] && !hasTag(rule, geoPrefix) && !strings.HasPrefix(target, "~") {
			repeat("deny", rule, []string{destination.Users}, geoClients)
		}
	}
	for n, g := range use.geo {
		var users []string
		for _, email := range g.emails {
			users = append(users, email, destination.OfClient(email))
		}
		for i, geo := range g.rules {
			for k, rule := range geoRules(geo.Match) {
				rule["user"] = users
				add(fmt.Sprintf("geo-%d-%d-%d", n, i, k), to(geo.Exit, rule))
			}
		}
	}
	if len(use.ticked) > 0 {
		for _, r := range rules {
			if rule, _ := r.(map[string]any); hasTag(rule, geoPrefix) {
				repeat("server-geo", rule, []string{destination.Users}, nil)
			}
		}
	}
	for _, id := range use.ticked {
		add(id, to(id, map[string]any{"user": []string{destination.Rule(id)}}))
	}
	add(strings.TrimPrefix(exitLast, exitPrefix+"-"), map[string]any{"user": []string{destination.Users}, "outboundTag": exitBlock})
	routing["rules"] = append(added, rules...)
	if len(guarded) > 0 {
		list, _ := routing["balancers"].([]any)
		for _, b := range slices.Clone(list) {
			if known, _ := b.(map[string]any); known != nil {
				if tag, _ := known["tag"].(string); guarded[tag] {
					copied := maps.Clone(known)
					copied["tag"], copied["fallbackTag"] = exitPrefix+"-"+tag, exitBlock
					list = append(list, copied)
				}
			}
		}
		routing["balancers"] = list
	}

	if cfg.RouterConfig, err = json.Marshal(routing); err != nil {
		return err
	}
	cfg.OutboundConfigs, err = json.Marshal(withExitBlock(outbounds))
	return err
}

// ruleUsers lists the clients a rule is for, nil when it is for everyone. A pattern was
// written for the names of clients, not for those of their destination users, so it is
// tried on the clients here.
func ruleUsers(rule map[string]any, clients []string) []string {
	var own selectorList
	raw, _ := json.Marshal(rule["user"])
	if rule["user"] == nil || json.Unmarshal(raw, &own) != nil || len(own) == 0 {
		return nil
	}
	users := []string{}
	for _, user := range own {
		pattern, ok := strings.CutPrefix(user, "regexp:")
		if !ok || pattern == "" { // the core takes a bare "regexp:" for a name
			users = append(users, user)
			continue
		}
		if re, err := regexp.Compile(pattern); err == nil { // the core ignores a broken one too
			users = append(users, slices.DeleteFunc(slices.Clone(clients), func(c string) bool { return !re.MatchString(c) })...)
		}
	}
	return users
}

// withoutExits takes what injectExits added out of a finished config again.
func withoutExits(cfg *xray.Config) (*xray.Config, error) {
	plain := *cfg
	routing, err := routingMap(cfg.RouterConfig)
	if err != nil {
		return nil, err
	}
	rules, _ := routing["rules"].([]any)
	routing["rules"] = slices.DeleteFunc(slices.Clone(rules), func(r any) bool {
		rule, _ := r.(map[string]any)
		tag, _ := rule["ruleTag"].(string)
		return strings.HasPrefix(tag, exitPrefix)
	})
	if list, ok := routing["balancers"].([]any); ok {
		routing["balancers"] = slices.DeleteFunc(slices.Clone(list), func(b any) bool {
			known, _ := b.(map[string]any)
			tag, _ := known["tag"].(string)
			return strings.HasPrefix(tag, exitPrefix)
		})
	}
	var outbounds []json.RawMessage
	if err := json.Unmarshal(cfg.OutboundConfigs, &outbounds); err != nil {
		return nil, err
	}
	outbounds = slices.DeleteFunc(outbounds, func(raw json.RawMessage) bool {
		var o exitOutbound
		return json.Unmarshal(raw, &o) == nil && strings.HasPrefix(o.Tag, exitPrefix)
	})
	if plain.RouterConfig, err = json.Marshal(routing); err != nil {
		return nil, err
	}
	plain.OutboundConfigs, err = json.Marshal(outbounds)
	return &plain, err
}

// usesRoutingScript: with a script the core ignores routing rules, so destination users
// would leave through whatever the script says.
func usesRoutingScript(routing json_util.RawMessage) bool {
	_, found, err := localLua(routing, true)
	return found || err != nil
}

var errExitScript = errors.New("destinations of clients, subscriptions and groups need routing rules, which a routing script replaces: remove the script or them")

// checkDestinations refuses destinations and Geo rules the core could not apply.
// What a client already has stays editable.
func (s *InboundService) checkDestinations(clients, old []model.Client) error {
	clients = slices.DeleteFunc(slices.Clone(clients), func(c model.Client) bool {
		return len(c.Exits)+len(c.Geo) == 0 || slices.ContainsFunc(old, func(o model.Client) bool {
			return slices.Equal(o.Exits, c.Exits) && reflect.DeepEqual(o.Geo, c.Geo)
		})
	})
	if len(clients) == 0 {
		return nil
	}
	for _, client := range clients {
		if len(client.Exits) > 50 {
			return common.NewError("too many destinations for one client: at most 50")
		}
		if err := checkGeo(client.Geo); err != nil {
			return err
		}
	}
	template, err := (&SettingService{}).GetXrayConfigTemplate()
	if err != nil {
		return err
	}
	var config struct{ Routing json_util.RawMessage }
	if err := json.Unmarshal([]byte(template), &config); err != nil {
		return err
	}
	if usesRoutingScript(config.Routing) {
		return errExitScript
	}
	return nil
}

// SyncExits brings the rules for destinations up to date in the running core after
// clients changed. It starts from the config the core runs with, so changes the admin
// saved but did not apply yet stay out. What cannot be done live waits for a restart.
func (s *XrayService) SyncExits() {
	lock.Lock()
	defer lock.Unlock()
	if !s.IsXrayRunning() {
		return
	}
	if err := s.syncExits(); err != nil {
		logger.Warning("destinations need a restart of Xray:", err)
		s.SetToNeedRestart()
	}
}

// applyExitList takes over a list of exits that changed nothing in the config itself, such
// as another member of a group that is not in use.
func (s *XrayService) applyExitList(exits []byte) error {
	running := p.GetConfig()
	if bytes.Equal(running.Exits, exits) {
		return nil
	}
	applied := *running
	applied.Exits = exits
	if err := p.Applied(&applied); err != nil {
		return err
	}
	return s.syncExits()
}

// appliedSubs lists the subscriptions and groups the running core was configured with. The
// template may hold changes the admin did not apply yet.
func appliedSubs(running *xray.Config) []subExit {
	var source exitSource
	_ = json.Unmarshal(running.Exits, &source.Exits)
	return source.subs()
}

func (s *XrayService) syncExits() error {
	inbounds, err := s.inboundService.GetAllInbounds()
	if err != nil {
		return err
	}
	template, err := s.settingService.GetXrayConfigTemplate()
	if err != nil {
		return err
	}
	var source, named exitSource
	if err := json.Unmarshal([]byte(template), &named); err != nil {
		return err
	}
	running := p.GetConfig()
	use, subs := s.exitUse(inbounds), appliedSubs(running)
	if use.empty() && len(subs) == 0 && !bytes.Contains(running.RouterConfig, []byte(`"`+exitPrefix)) {
		return nil
	}
	wanted, err := withoutExits(running)
	if err != nil {
		return err
	}
	states, err := exitStates(subs)
	if err != nil {
		return err
	}
	// what was downloaded for an address that is not applied yet is not for this core: such an
	// exit goes on with what it has
	current := slices.DeleteFunc(slices.Clone(subs), func(e subExit) bool { return e.URL != "" && states[e.ID].Source != e.URL })
	if err := addSubExits(wanted, current, states); err != nil {
		return err
	}
	// The ids belong to the outbounds and balancers as they run, not as they are saved: a tag
	// may lead somewhere else after the next apply. Portals are clients, which apply at once.
	for _, e := range named.Exits {
		if slices.Contains(use.portals, e.Tag) {
			source.Exits = append(source.Exits, e)
		}
	}
	named.Exits = nil
	_ = json.Unmarshal(running.Exits, &named.Exits)
	source.Exits = append(source.Exits, named.Exits...)
	if err := json.Unmarshal(wanted.OutboundConfigs, &source.Outbounds); err != nil {
		return err
	}
	if err := json.Unmarshal(wanted.RouterConfig, &source.Routing); err != nil {
		return err
	}
	if err := injectExits(wanted, use, source.exits(use.portals)); err != nil {
		return err
	}
	if err := addExitProbe(wanted, subs, states, exitPortFree); err != nil {
		return err
	}
	before := destination.Ready()
	if err := s.pushLive(running, wanted); err != nil {
		return err
	}
	if !before && destination.Ready() {
		return s.addDestinationUsers(inbounds)
	}
	return nil
}

// addDestinationUsers adds the users that had to wait for the first rules.
func (s *XrayService) addDestinationUsers(inbounds []*model.Inbound) error {
	api := xray.XrayAPI{}
	if err := api.Init(p.GetAPIPort()); err != nil {
		return err
	}
	defer api.Close()
	for _, inbound := range inbounds {
		if !inbound.Enable || !destination.Supported(string(inbound.Protocol)) {
			continue
		}
		runtime, err := s.inboundService.buildRuntimeInboundForAPI(database.GetDB(), inbound)
		if err != nil {
			return err
		}
		var settings struct{ Clients []map[string]any }
		if err := json.Unmarshal([]byte(runtime.Settings), &settings); err != nil {
			return err
		}
		for _, client := range settings.Clients {
			email, _ := client["email"].(string)
			if _, id := destination.Split(email); id == "" {
				continue
			}
			if err := api.AddUser(string(inbound.Protocol), inbound.Tag, client); err != nil && !strings.Contains(err.Error(), "already exists") {
				return err
			}
		}
	}
	return nil
}

// noteRules records whether the config of the running core has the rules for destinations.
func noteRules(cfg *xray.Config) {
	destination.SetReady(cfg != nil && bytes.Contains(cfg.RouterConfig, []byte(`"`+exitLast+`"`)))
}

// holds lists the balancers that lose every outbound they can pick when a change begins,
// with the one they get instead. A balancer that finds no outbound uses the default one;
// one that is told to use a missing outbound fails instead. The rules that come with the
// change end this, so then there are always some.
func holds(running, wanted *xray.Config, change *xray.LiveChange) (map[string]string, error) {
	var before, after exitSource
	_ = json.Unmarshal(running.RouterConfig, &before.Routing)
	_ = json.Unmarshal(running.OutboundConfigs, &before.Outbounds)
	_ = json.Unmarshal(wanted.RouterConfig, &after.Routing)
	_ = json.Unmarshal(wanted.OutboundConfigs, &after.Outbounds)
	picks := func(s *exitSource, tag string) (tags []string) {
		i := slices.IndexFunc(s.Routing.Balancers, func(b exitBalancer) bool { return b.Tag == tag })
		if i < 0 {
			return nil
		}
		for _, o := range s.Outbounds {
			if slices.ContainsFunc(s.Routing.Balancers[i].Selector, func(prefix string) bool { return strings.HasPrefix(o.Tag, prefix) }) {
				tags = append(tags, o.Tag)
			}
		}
		return tags
	}
	held := map[string]string{}
	for _, b := range before.Routing.Balancers {
		now := picks(&before, b.Tag)
		if len(now) == 0 || slices.ContainsFunc(now, func(tag string) bool { return !slices.Contains(change.Remove, tag) }) {
			continue
		}
		held[b.Tag] = exitBlock
		// an outbound that is about to be replaced may still lead somewhere else
		if next := picks(&after, b.Tag); len(next) > 0 && (slices.Contains(now, next[0]) || !slices.Contains(change.Remove, next[0])) {
			held[b.Tag] = next[0]
		}
	}
	if len(held) > 0 && !bytes.Contains(running.API, []byte(`"RoutingService"`)) {
		return nil, errors.New(`a balancer loses its outbound, which needs "RoutingService" in api.services of the Xray config`)
	}
	if len(held) > 0 && change.Routing == nil {
		// not just the end of the hold: the choice of an exit may be an override as well
		change.Routing = json.RawMessage(wanted.RouterConfig)
	}
	return held, nil
}

// reusedTag finds a tag that belongs to another exit after a change. Outbounds are replaced
// before the rules, so for a moment users of the old exit would leave through the new one.
func reusedTag(running, wanted *xray.Config) string {
	exits := func(cfg *xray.Config) []Exit {
		var source exitSource
		_ = json.Unmarshal(cfg.Exits, &source.Exits)
		_ = json.Unmarshal(cfg.OutboundConfigs, &source.Outbounds)
		_ = json.Unmarshal(cfg.RouterConfig, &source.Routing)
		return source.exits(nil)
	}
	after := exits(wanted)
	for _, e := range exits(running) {
		if slices.ContainsFunc(after, func(o Exit) bool { return o.Tag == e.Tag && o.ID != e.ID }) {
			return e.Tag
		}
	}
	return ""
}

func holdExits(api *xray.XrayAPI, held map[string]string) error {
	for tag, target := range held {
		if err := api.OverrideBalancer(tag, target); err != nil {
			return err
		}
	}
	return nil
}

// pushLive moves the running core from one config to another through its API.
func (s *XrayService) pushLive(running, wanted *xray.Config) error {
	change, err := xray.PlanLiveChange(running, wanted)
	if err != nil {
		return err
	}
	probe := wanted.InboundConfigs[len(running.InboundConfigs):] // at most the one that measures exits
	if change.Empty() && len(probe) == 0 {
		return nil
	}
	api := xray.XrayAPI{}
	if err := api.Init(p.GetAPIPort()); err != nil {
		return err
	}
	defer api.Close()
	for _, inbound := range probe {
		raw, err := json.Marshal(inbound)
		if err != nil {
			return err
		}
		if err := api.AddInbound(raw); err != nil {
			return err
		}
	}
	held, err := holds(running, wanted, change)
	if err != nil {
		return err
	}
	send, err := api.PrepareLive(change)
	if err != nil {
		return err
	}
	if err := holdExits(&api, held); err != nil {
		return err
	}
	if err := send(); err != nil {
		return err
	}
	noteRules(wanted)
	return p.Applied(wanted)
}
