package service

import (
	"encoding/json"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"github.com/mhsanaei/3x-ui/v2/database/model"
	"github.com/mhsanaei/3x-ui/v2/util/destination"
	"github.com/mhsanaei/3x-ui/v2/xray"
)

const exitTemplate = `{"outbounds":[{"tag":"direct","protocol":"freedom"},{"tag":"de","protocol":"vless"},{"tag":"nl/1","protocol":"vless"},
	{"tag":"blocked","protocol":"blackhole"},{"tag":"bridge","protocol":"vless","settings":{"reverse":{"tag":"b"}}},{"tag":"~panel-x","protocol":"socks"}],
	"routing":{"rules":[{"inboundTag":["api"],"outboundTag":"api"},{"domain":["bank.ir"],"outboundTag":"direct"},{"ip":["geoip:ir"],"outboundTag":"blocked"},
	{"user":["ali"],"protocol":["bittorrent"],"outboundTag":"blocked"},{"port":"443","outboundTag":"de"}],
	"balancers":[{"tag":"nl","selector":["nl/"],"strategy":{"type":"leastPing"}},{"tag":"empty","selector":["zz"]}]}%}`

func exitSetup(t *testing.T, entries string) (*xray.Config, *exitSource) {
	t.Helper()
	raw := strings.Replace(exitTemplate, "%", entries, 1)
	cfg, source := &xray.Config{}, &exitSource{}
	if err := json.Unmarshal([]byte(raw), cfg); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal([]byte(raw), source); err != nil {
		t.Fatal(err)
	}
	return cfg, source
}

func TestExitList(t *testing.T) {
	_, source := exitSetup(t, "")
	var tags []string
	for _, e := range source.exits([]string{"portal"}) {
		tags = append(tags, e.Tag)
		if e.ID != destination.ID(e.Tag) || e.Name != e.Tag {
			t.Error(e)
		}
	}
	if !slices.Equal(tags, []string{"direct", "de", "nl/1", "nl", "empty", "portal"}) {
		t.Fatal(tags)
	}
	// "de" was once called "old": it keeps its links, and a new "old" must not take them over
	_, source = exitSetup(t, `,"exits":[{"id":"`+destination.ID("old")+`","tag":"de","name":"Germany"}]`)
	source.Outbounds = append(source.Outbounds, exitOutbound{Tag: "old", Protocol: "socks"})
	exits := source.exits(nil)
	if exits[1].ID != destination.ID("old") || exits[1].Name != "Germany" || exits[len(exits)-3].Tag != "old" || exits[len(exits)-3].ID == exits[1].ID {
		t.Fatal(exits)
	}
}

func TestInjectExits(t *testing.T) {
	cfg, source := exitSetup(t, "")
	before := *cfg
	exits := source.exits([]string{"portal"})
	if err := injectExits(cfg, &exitUse{}, exits); err != nil || !cfg.Equals(&before) {
		t.Fatal("without ticks nothing may change:", err)
	}
	gone, empty := destination.ID("gone"), destination.ID("empty")
	ticked := []string{destination.ID("de"), destination.ID("nl"), destination.ID("portal"), gone, empty}
	slices.Sort(ticked)
	use := &exitUse{ticked: ticked, portals: []string{"portal"}}
	if err := injectExits(cfg, use, exits); err != nil {
		t.Fatal(err)
	}
	var routing struct {
		Rules []struct {
			User                              []string
			OutboundTag, BalancerTag, RuleTag string
			IP                                []string
		}
	}
	if err := json.Unmarshal(cfg.RouterConfig, &routing); err != nil {
		t.Fatal(err)
	}
	ways := map[string]string{destination.ID("de"): "de", destination.ID("nl"): "~panel-exit-nl", destination.ID("portal"): "portal", gone: exitBlock, empty: exitBlock}
	want := []string{destination.Users + " blocked", destination.OfClient("ali") + " blocked"}
	for _, id := range ticked {
		want = append(want, destination.Rule(id)+" "+ways[id])
	}
	want = append(want, destination.Users+" "+exitBlock)
	var got []string
	for _, r := range routing.Rules[:len(routing.Rules)-5] {
		if len(r.User) != 1 || !strings.HasPrefix(r.RuleTag, "~panel-exit-") {
			t.Error("a generated rule must only match destination users:", r)
		}
		got = append(got, r.User[0]+" "+r.OutboundTag+r.BalancerTag)
	}
	if !slices.Equal(got, want) {
		t.Errorf("got  %q\nwant %q", got, want)
	}
	if !strings.Contains(string(cfg.RouterConfig), `{"fallbackTag":"~panel-exit-block","selector":["nl/"],"strategy":{"type":"leastPing"},"tag":"~panel-exit-nl"}`) {
		t.Error("a balancer without a fallback needs one, or the core uses the default outbound:", string(cfg.RouterConfig))
	}
	if routing.Rules[len(routing.Rules)-4].OutboundTag != "direct" || len(routing.Rules[len(routing.Rules)-1].User) != 0 {
		t.Error("the rules of the admin must stay as they were")
	}
	// taking them out and building again must give the same config, or Xray restarts for nothing
	plain, err := withoutExits(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(plain.RouterConfig)+string(plain.OutboundConfigs), exitPrefix) {
		t.Fatal("left behind")
	}
	if err := injectExits(plain, use, exits); err != nil || !plain.Equals(cfg) {
		t.Fatal("a second build differs", err)
	}
}

func TestGeneratedInboundDestinations(t *testing.T) {
	id := destination.ID("de")
	in := model.Inbound{Protocol: model.VLESS, Tag: "in", Settings: `{"clients":[{"id":"bd01b06a-f7ce-4a43-8734-ad4c43c442f1","email":"ali","enable":true,"exits":["` + id + `"]},
		{"id":"bd01b06a-f7ce-4a43-8734-ad4c43c442f2","email":"off","enable":false,"exits":["` + id + `"]},{"id":"bd01b06a-f7ce-4a43-8734-ad4c43c442f3","email":"spent","enable":true,"exits":["` + id + `"]}]}`,
		ClientStats: []xray.ClientTraffic{{Email: "spent", Enable: false}}}
	emails := func(destinations bool) (list []string) {
		cfg, err := generatedInbound(in, destinations)
		if err != nil || strings.Contains(string(cfg.Settings), "exits") {
			t.Fatal(string(cfg.Settings), err)
		}
		var s struct{ Clients []struct{ Email, ID string } }
		if err := json.Unmarshal(cfg.Settings, &s); err != nil {
			t.Fatal(err)
		}
		for _, c := range s.Clients {
			list = append(list, c.Email)
		}
		return list
	}
	if got := emails(true); !slices.Equal(got, []string{"ali", "ali/~" + id}) {
		t.Fatal("only clients in service have destinations:", got)
	}
	if got := emails(false); !slices.Equal(got, []string{"ali"}) {
		t.Fatal(got)
	}
}

func TestGeoOrder(t *testing.T) {
	raw := `{"outbounds":[{"tag":"direct","protocol":"freedom"},{"tag":"de","protocol":"vless"},{"tag":"blocked","protocol":"blackhole"}],
		"routing":{"rules":[{"ruleTag":"~geo-1","domain":["geosite:ads"],"outboundTag":"blocked"},{"port":"25","outboundTag":"blocked"},{"port":"53","outboundTag":"direct"}]}}`
	cfg, source := &xray.Config{}, &exitSource{}
	if json.Unmarshal([]byte(raw), cfg) != nil || json.Unmarshal([]byte(raw), source) != nil {
		t.Fatal("setup")
	}
	de := destination.ID("de")
	use := &exitUse{ticked: []string{de}, geo: []geoUser{{[]string{"ali"}, []model.GeoRule{
		{Match: []string{"geoip:ir", "geosite:category-ir", "example.org", "10.1.0.0/16", "::1"}, Exit: de}, {Match: []string{"full:a.b"}, Exit: "block"}}}}}
	if err := injectExits(cfg, use, source.exits(nil)); err != nil {
		t.Fatal(err)
	}
	var routing struct {
		Rules []struct {
			User, Domain, IP  []string
			Port, OutboundTag string
		}
	}
	if err := json.Unmarshal(cfg.RouterConfig, &routing); err != nil {
		t.Fatal(err)
	}
	ali := []string{"ali", destination.OfClient("ali")}
	for i, want := range []struct {
		user        []string
		domain, tag string
	}{
		{[]string{destination.Users, "ali"}, "", "blocked"}, // port 25, before anything a client may choose
		{ali, "geosite:category-ir domain:example.org", "de"}, {ali, "", "de"}, {ali, "full:a.b", exitBlock},
		{[]string{destination.Users}, "geosite:ads", "blocked"}, // the server's list after the client's own
		{[]string{destination.Rule(de)}, "", "de"}, {[]string{destination.Users}, "", exitBlock},
		{nil, "geosite:ads", "blocked"},
	} {
		if r := routing.Rules[i]; !slices.Equal(r.User, want.user) || strings.Join(r.Domain, " ") != want.domain || r.OutboundTag != want.tag {
			t.Errorf("rule %d: %+v, want %+v", i, r, want)
		}
	}
	if got := routing.Rules[2].IP; !slices.Equal(got, []string{"geoip:ir", "10.1.0.0/16", "::1"}) {
		t.Error(got)
	}
	for _, bad := range []model.GeoRule{{Match: []string{" "}, Exit: de}, {Match: []string{"a.b"}, Exit: "x"}, {Match: []string{"regexp:("}, Exit: "block"}} {
		if checkGeo([]model.GeoRule{bad}) == nil {
			t.Error("accepted", bad)
		}
	}
	if err := checkGeo([]model.GeoRule{{Match: []string{"a.b", "1.2.3.4"}, Exit: "block"}}); err != nil {
		t.Error(err)
	}
}

// A block for some clients also covers their destinations, and nobody else's.
func TestBlocksOfClients(t *testing.T) {
	use := &exitUse{ticked: []string{destination.ID("de")}, clients: []string{"ali", "alina", "sara"}}
	for user, want := range map[string][]string{
		`"ali"`:                       {destination.OfClient("ali")},
		`"ali,sara"`:                  {destination.OfClient("ali"), destination.OfClient("sara")},
		`["regexp:^ali$"]`:            {destination.OfClient("ali")},
		`["regexp:^ali","sara"]`:      {destination.OfClient("ali"), destination.OfClient("alina"), destination.OfClient("sara")},
		`"regexp:^nobody$"`:           {destination.Rule(destination.ID("de"))}, // not repeated: the next rule is the first
		`["regexp:","sara"]`:          {destination.OfClient("regexp:"), destination.OfClient("sara")},
		`[]`:                          {destination.Users},
		`null`:                        {destination.Users},
		`["regexp:(","regexp:^sara"]`: {destination.OfClient("sara")},
	} {
		raw := `{"outbounds":[{"tag":"de","protocol":"vless"},{"tag":"blocked","protocol":"blackhole"}],"routing":{"rules":[{"port":"25","outboundTag":"blocked","user":` + user + `}]}}`
		cfg, source := &xray.Config{}, &exitSource{}
		if json.Unmarshal([]byte(raw), cfg) != nil || json.Unmarshal([]byte(raw), source) != nil {
			t.Fatal("setup")
		}
		if err := injectExits(cfg, use, source.exits(nil)); err != nil {
			t.Fatal(err)
		}
		var routing struct{ Rules []struct{ User selectorList } }
		if err := json.Unmarshal(cfg.RouterConfig, &routing); err != nil || !slices.Equal(routing.Rules[0].User, want) {
			t.Error(user, routing.Rules[0].User, err)
		}
	}
}

func TestServerGeoIsChecked(t *testing.T) {
	for raw, good := range map[string]bool{
		`{"rules":[{"ruleTag":"~geo-1-d","domain":["regexp:("],"outboundTag":"direct"}]}`: false,
		`{"rules":[{"ruleTag":"~geo-1-d","domain":["domain:a.ir"],"balancerTag":"b"}]}`:   true,
		`{"rules":[{"ruleTag":"mine","domain":["regexp:("],"outboundTag":"direct"}]}`:     true,
		`null`: true, ``: true,
	} {
		if err := checkServerGeo([]byte(raw)); (err == nil) != good {
			t.Error(raw, err)
		}
	}
	if err := checkServerGeo([]byte(`{"rules":[{"type":"field","enabled":false,"ruleTag":"~geo-1-d","domain":["regexp:("],"outboundTag":"direct"}]}`)); err != nil {
		t.Error("a rule that is switched off never reaches the core:", err)
	}
	soon := `{"type":"field","ruleTag":"~geo-1-d","domain":["ext:geosite_IR.dat:x"],"outboundTag":"direct"}`
	if err := checkServerGeo([]byte(`{"rules":[` + soon + `]}`)); err != nil {
		t.Error("the panel downloads this file:", err)
	}
	for _, bad := range []string{
		`{"rules":[{"type":"field","ruleTag":"~geo-1-d","domain":["ext:geosite_IR.dat:x","regexp:("],"outboundTag":"direct"}]}`,
		`{"rules":[{"type":"field","ruleTag":"~geo-1-d","domain":["geosite:no-such"],"balancerTag":"b"}]}`,
		`{"rules":[{"type":"field","ruleTag":"~geo-1-d","domain":["ext:geosite_typo.dat:x"],"outboundTag":"direct"}]}`,
		`{"rules":[` + soon + `,{"type":"field","ruleTag":"~geo-2-d","domain":["regexp:("],"outboundTag":"direct"}]}`,
	} {
		if checkServerGeo([]byte(bad)) == nil {
			t.Error("the core would not start with", bad)
		}
	}
}

// Every balancer that is about to lose all it can pick is told what to use meanwhile.
func TestHolds(t *testing.T) {
	config := func(routing, outbounds string) *xray.Config {
		return &xray.Config{API: []byte(`{"services":["RoutingService"]}`), RouterConfig: []byte(routing), OutboundConfigs: []byte(outbounds)}
	}
	balancers := `{"balancers":[{"tag":"best","selector":["de"]},{"tag":"mixed","selector":"de,nl"},{"tag":"empty","selector":["zz"]},{"tag":"last","selector":["fr"]}]}`
	running := config(balancers, `[{"tag":"direct"},{"tag":"de-1"},{"tag":"de-2"},{"tag":"nl"},{"tag":"fr"}]`)
	wanted := config(balancers, `[{"tag":"direct"},{"tag":"de-2"},{"tag":"nl"}]`)
	change := &xray.LiveChange{Remove: []string{"de-1", "de-2", "fr"}}
	got, err := holds(running, wanted, change)
	if err != nil || len(got) != 2 || got["best"] != "de-2" || got["last"] != exitBlock || change.Routing == nil {
		t.Error(got, change.Routing)
	}
	change = &xray.LiveChange{Remove: []string{"de-1"}}
	if got, err := holds(running, wanted, change); err != nil || len(got) != 0 || change.Routing != nil {
		t.Error("one is left:", got, err)
	}
	// "nl" is replaced as well, so until then it is the wrong way for "last"
	other := config(`{"balancers":[{"tag":"last","selector":["nl"]}]}`, `[{"tag":"direct"},{"tag":"nl"}]`)
	if got, _ := holds(running, other, &xray.LiveChange{Remove: []string{"fr", "nl"}}); got["last"] != exitBlock {
		t.Error("leaves through an outbound that is about to change:", got)
	}
	running.API = []byte(`{"services":["HandlerService"]}`)
	if _, err := holds(running, wanted, &xray.LiveChange{Remove: []string{"fr"}}); err == nil {
		t.Error("a core that cannot be told needs a restart")
	}
}

func TestReusedTag(t *testing.T) {
	config := func(outbounds, exits string) *xray.Config {
		return &xray.Config{OutboundConfigs: []byte(outbounds), Exits: []byte(exits)}
	}
	running := config(`[{"tag":"de","protocol":"vless"},{"tag":"nl","protocol":"vless"}]`, `[]`)
	if got := reusedTag(running, config(`[{"tag":"holland","protocol":"vless"},{"tag":"de","protocol":"vless"}]`, `[{"id":"`+destination.ID("nl")+`","tag":"holland"}]`)); got != "" {
		t.Error("a new name is not a reused one:", got)
	}
	if got := reusedTag(running, config(`[{"tag":"de","protocol":"vless"}]`, `[{"id":"`+destination.ID("nl")+`","tag":"de"}]`)); got != "de" {
		t.Error("not seen:", got)
	}
}

func TestSelectorAsText(t *testing.T) {
	var source exitSource
	if err := json.Unmarshal([]byte(`{"routing":{"balancers":[{"tag":"b","selector":"a,c"}]}}`), &source); err != nil || len(source.Routing.Balancers[0].Selector) != 2 {
		t.Fatal(source, err)
	}
}

func TestUsableAddress(t *testing.T) {
	for address, want := range map[string]bool{
		"203.0.113.7": true, "10.0.0.9": true, "2001:db8::7": true,
		"127.0.0.1": false, "169.254.1.1": false, "::1": false, "fe80::1": false, "fd00::1": false,
	} {
		if got := usableAddress(netip.MustParseAddr(address)); got != want {
			t.Errorf("%s: got %v", address, got)
		}
	}
}
