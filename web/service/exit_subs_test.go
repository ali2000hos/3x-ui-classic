package service

import (
	"encoding/json"
	"errors"
	"github.com/mhsanaei/3x-ui/v2/database"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/mhsanaei/3x-ui/v2/database/model"
	"github.com/mhsanaei/3x-ui/v2/util/destination"
	"github.com/mhsanaei/3x-ui/v2/util/sharelink"
	"github.com/mhsanaei/3x-ui/v2/xray"
)

const memberID = "bd01b06a-f7ce-4a43-8734-ad4c43c442f1"

func tlsLink(host, id, name string) string {
	return "vless://" + id + "@" + host + ":443?type=ws&path=%2Fa&security=tls&sni=example.com&encryption=none#" + name
}

func TestReadMembers(t *testing.T) {
	other := strings.Replace(memberID, "bd", "be", 1)
	members, skipped := readMembers([]string{
		tlsLink("1.2.3.4", memberID, "one"), tlsLink("de.example.com", memberID, "two"),
		tlsLink("1.2.3.4", other, "same way in"), tlsLink("127.0.0.1", memberID, "loopback"), tlsLink("[::1]", memberID, "v6"),
		tlsLink("10.0.0.1", memberID, "private"), tlsLink("localhost", memberID, "name"), "socks://127.0.0.1:1080#info", "tuic://x@1.2.3.4:1",
		"vless://" + memberID + "@1.2.3.4:80?type=tcp&security=none&encryption=none#the core refuses it",
	})
	if len(members) != 2 || skipped != 8 || members[0].Name != "one" || members[1].Name != "two" {
		t.Fatal(members, skipped)
	}
	again, _ := readMembers([]string{tlsLink("1.2.3.4", other, "new name")})
	if again[0].Key != members[0].Key || members[0].Key == members[1].Key {
		t.Error("a key follows the way in, not the credential or the name")
	}
	many := make([]string, exitMaxMembers+5)
	for i := range many {
		many[i] = tlsLink("1.2.3."+string(rune('0'+i%10))+string(rune('0'+i/10%10)), memberID, "x") + strings.Repeat("x", i)
	}
	if got, _ := readMembers(many); len(got) > exitMaxMembers {
		t.Error("no limit:", len(got))
	}
}

func TestMemberIsCleaned(t *testing.T) {
	var outbound map[string]any
	_ = json.Unmarshal([]byte(`{"protocol":"vless","sendThrough":"1.1.1.1","proxySettings":{"tag":"direct"},"settings":{"address":"1.2.3.4"},
		"streamSettings":{"sockopt":{"dialerProxy":"x"},"tlsSettings":{"masterKeyLog":"/etc/x","certificates":[{"certificateFile":"/etc/passwd"}]}}}`), &outbound)
	if !memberAllowed(outbound) {
		t.Fatal("refused")
	}
	if raw, _ := json.Marshal(outbound); strings.Contains(string(raw), "/etc") || strings.Contains(string(raw), "dialerProxy") || strings.Contains(string(raw), "sendThrough") || strings.Contains(string(raw), "proxySettings") {
		t.Error(string(raw))
	}
	for _, inside := range []string{`"settings":{"address":"LOCALHOST."}`, `"settings":{"address":"1.2.3.4"},"x":{"downloadSettings":{"address":"10.0.0.1"}}`,
		`"settings":{"address":"1.2.3.4"},"x":{"echConfigList":"example.com+https://127.0.0.1:8443/dns-query"}`, `"settings":{"address":"1.2.3.4"},"x":{"resolvers":["udp://[::1]:53"]}`,
		`"settings":{"address":"1.2.3.4"},"x":{"echConfigList":"example.com+udp://a@10.0.0.1:53"}`,
		`"settings":{"address":"1.2.3.4"},"x":["192.168.1.1:53"]`, `"settings":{"address":"1.2.3.4"},"x":["10.1.2.3/24"]`, `"settings":{"address":"1.2.3.4"},"x":["8.0.0.0/5"]`,
		`"settings":{"address":"1.2.3.4"},"x":["::/0"]`, `"settings":{"address":"1.2.3.4"},"x":["fe80::1%eth0"]`, `"settings":{"address":"1.2.3.4"},"x":["::ffff:10.0.0.0/104"]`} {
		var member map[string]any
		_ = json.Unmarshal([]byte(`{"protocol":"vless",`+inside+`}`), &member)
		if memberAllowed(member) {
			t.Error(inside)
		}
	}
	if warp, _, err := sharelink.Outbound("masque://a2V5@1.2.3.4?publickey=a2V5"); err != nil || !memberAllowed(warp) {
		t.Error("the address inside a WARP tunnel is no way into this network:", err)
	}
	if ips, _ := memberHosts(map[string]any{"remoteIPs": []any{"1.2.3.0/24", "2001:db8::/64"}}); slices.ContainsFunc(ips, blockedMember) {
		t.Error("public ranges for port hopping:", ips)
	}
	if _, names := memberHosts(map[string]any{"address": "a.example", "password": "secret.example:1", "ech": "b.example+https://c.example/q?x", "sni": "d.example"}); len(names) != 2 {
		t.Error("only names it connects to are looked up:", names)
	}
	for _, protocol := range []string{"freedom", "wireguard", "loopback"} {
		if memberAllowed(map[string]any{"protocol": protocol, "settings": map[string]any{"address": "1.2.3.4"}}) {
			t.Error(protocol)
		}
	}
}

func TestSubExits(t *testing.T) {
	const id = "0123abcd"
	raw := `{"outbounds":[{"tag":"direct","protocol":"freedom"},{"tag":"blocked","protocol":"blackhole"},{"tag":"de","protocol":"vless"}],
		"routing":null,"exits":[{"id":"` + id + `","tag":"germany","name":"Germany","source":{"url":"https://x.example/s"}},{"id":"0123abce","tag":"bad/tag","source":{"url":"https://x.example/s"}}]}`
	cfg, source := &xray.Config{}, &exitSource{}
	if json.Unmarshal([]byte(raw), cfg) != nil || json.Unmarshal([]byte(raw), source) != nil {
		t.Fatal("setup")
	}
	subs := source.subs()
	if len(subs) != 1 || subs[0].Hours != 1 {
		t.Fatal(subs)
	}
	target := func() string {
		var routing struct{ Balancers []exitBalancer }
		if err := json.Unmarshal(cfg.RouterConfig, &routing); err != nil || len(routing.Balancers) != 1 || len(routing.Balancers[0].Selector) != 1 {
			t.Fatal(err, string(cfg.RouterConfig))
		}
		return routing.Balancers[0].Selector[0]
	}
	build := func(state model.ExitState) {
		t.Helper()
		if err := addSubExits(cfg, subs, map[string]model.ExitState{id: state}); err != nil {
			t.Fatal(err)
		}
	}
	build(model.ExitState{})
	if target() != exitBlock {
		t.Error("nothing downloaded yet must block:", target())
	}
	members, _ := readMembers([]string{tlsLink("1.2.3.4", memberID, "one"), tlsLink("1.2.3.5", memberID, "two")})
	list, _ := json.Marshal(members)
	state := model.ExitState{Source: subs[0].URL, Members: string(list)}
	build(state)
	if target() != "germany/"+members[0].Key {
		t.Error("first one until measured:", target())
	}
	state.Choice = members[1].Key
	build(state)
	once := string(cfg.OutboundConfigs)
	if target() != "germany/"+members[1].Key {
		t.Error("choice:", target())
	}
	if build(state); string(cfg.OutboundConfigs) != once {
		t.Error("the same state must give the same config, or every refresh is a change")
	}
	state.Source = "https://other.example/s"
	if build(state); target() != exitBlock || strings.Contains(string(cfg.OutboundConfigs), "germany/") {
		t.Error("configurations of another address stay in use")
	}
	if plain, err := withoutExits(&xray.Config{RouterConfig: []byte("null"), OutboundConfigs: []byte("[]")}); err != nil || plain == nil {
		t.Error(err)
	}
}

func TestGroupExits(t *testing.T) {
	source := &exitSource{}
	raw := `{"outbounds":[{"tag":"direct","protocol":"freedom"},{"tag":"nord","protocol":"wireguard"},{"tag":"nord-2","protocol":"wireguard"}],"routing":{"rules":[{"port":"1","balancerTag":"nl"}],"balancers":[{"tag":"nl","selector":["blocked"]}]},
		"exits":[{"id":"0123abcd","tag":"nl","source":{"tags":["nord","portal","nord","~panel-x"]}}]}`
	cfg := &xray.Config{}
	if json.Unmarshal([]byte(raw), source) != nil || json.Unmarshal([]byte(raw), cfg) != nil {
		t.Fatal("setup")
	}
	subs := source.subs()
	build := func(choice string, free bool) (rules []struct{ RuleTag, OutboundTag, BalancerTag string }) {
		t.Helper()
		cfg = &xray.Config{}
		_ = json.Unmarshal([]byte(raw), cfg)
		states := map[string]model.ExitState{"0123abcd": {Choice: destination.ID(choice)}}
		if err := addSubExits(cfg, subs, states); err != nil {
			t.Fatal(err)
		}
		if err := injectExits(cfg, &exitUse{ticked: []string{"0123abcd"}}, []Exit{{ID: "0123abcd", Tag: "nl", Balancer: true}}); err != nil {
			t.Fatal(err)
		}
		if err := addExitProbe(cfg, subs, states, func(string) bool { return free }); err != nil {
			t.Fatal(err)
		}
		var routing struct {
			Rules []struct{ RuleTag, OutboundTag, BalancerTag string }
		}
		_ = json.Unmarshal(cfg.RouterConfig, &routing)
		return routing.Rules
	}
	rules := build("portal", true)
	if len(cfg.InboundConfigs) != 1 || rules[0].OutboundTag != "nord" || rules[1].OutboundTag != "portal" || rules[2].OutboundTag != exitBlock {
		t.Error("measuring:", rules)
	}
	for _, r := range [][]struct{ RuleTag, OutboundTag, BalancerTag string }{rules, build("portal", false)} {
		n := 0
		for _, rule := range r {
			if rule.BalancerTag == "nl" {
				if n++; rule.OutboundTag != "portal" {
					t.Error("a rule of a group names the outbound itself:", rule)
				}
			}
		}
		if n != 2 { // the destination and the rule of the admin
			t.Error(n, r)
		}
	}
	if len(cfg.InboundConfigs) != 0 {
		t.Error("the port is taken: no measuring")
	}
	if rules := build("gone", true); rules[3].OutboundTag != "nord" {
		t.Error("the first one until a choice:", rules)
	}
}

// A subscription in a group stands for the configuration it uses now.
func TestSubInGroup(t *testing.T) {
	source := &exitSource{}
	raw := `{"outbounds":[{"tag":"direct","protocol":"freedom"}],"routing":{"rules":[{"port":"1","balancerTag":"line"}]},"exits":[
		{"id":"0123abcd","tag":"line","source":{"tags":["germany","direct"],"ordered":true}},
		{"id":"0123abce","tag":"germany","source":{"url":"https://x.example/s"}}]}`
	if err := json.Unmarshal([]byte(raw), source); err != nil {
		t.Fatal(err)
	}
	members, _ := readMembers([]string{tlsLink("1.2.3.4", memberID, "one"), tlsLink("1.2.3.5", memberID, "two")})
	list, _ := json.Marshal(members)
	for want, state := range map[string]model.ExitState{
		"germany/" + members[1].Key: {Source: "https://x.example/s", Members: string(list), Choice: members[1].Key},
		exitBlock:                   {},
	} {
		cfg, subs := &xray.Config{}, source.subs()
		_ = json.Unmarshal([]byte(raw), cfg)
		states := map[string]model.ExitState{"0123abce": state}
		linkSubs(subs, states)
		if err := addSubExits(cfg, subs, states); err != nil {
			t.Fatal(err)
		}
		if err := addExitProbe(cfg, subs, states, func(string) bool { return true }); err != nil {
			t.Fatal(err)
		}
		var routing struct {
			Rules []struct{ OutboundTag, BalancerTag string }
		}
		_ = json.Unmarshal(cfg.RouterConfig, &routing)
		if last := routing.Rules[len(routing.Rules)-1]; last.BalancerTag != "line" || last.OutboundTag != want {
			t.Error(want, last)
		}
		if probeUsers(cfg)[want] == "" {
			t.Error("not measured:", want)
		}
		// the group leaves when the subscription found its own configuration dead, not before
		selector := &exitSelector{}
		exitWatcher.selectors["0123abce"] = selector
		defer delete(exitWatcher.selectors, "0123abce")
		selector.stats(state.Choice).add(exitSample{at: time.Now()})
		if works := subs[0].subWorks(subs[0].group[0]); works != (state.Choice != "") {
			t.Error("one failure:", want, works)
		}
		selector.stats(state.Choice).add(exitSample{at: time.Now()})
		if subs[0].subWorks(subs[0].group[0]) || subs[0].subWorks(subs[0].group[1]) {
			t.Error("dead, or no subscription:", want)
		}
	}
}

func TestCheckExitEntries(t *testing.T) {
	const out = `{"outbounds":[{"tag":"de-1"},{"tag":"de-2"}],"exits":[`
	for entries, want := range map[string]string{
		`{"id":"0000000a","tag":"g","source":{"tags":["de-1","de-2"],"ordered":true}},{"id":"0000000b","tag":"s","source":{"url":"https://x.example/s"}}`: "",
		`{"tag":"de-1","name":"only a name"},{"tag":"de-1"}`:                                                            "",
		`{"tag":"g","source":{"tags":["de-1"]}}`:                                                                        "8 hex",
		`{"id":"germany","tag":"g","source":{"tags":["de-1"]}}`:                                                         "8 hex",
		`{"id":"0000000a","tag":"g","source":{"tags":["de-1"]}},{"id":"0000000a","tag":"h","source":{"tags":["de-2"]}}`: "0000000a",
		`{"id":"0000000a","tag":"de-2"},{"id":"0000000a","tag":"h","source":{"tags":["de-2"]}}`:                         "0000000a",
		`{"id":"0000000a","tag":"g","source":{"tags":["de-1"]}},{"id":"0000000b","tag":"g","source":{"tags":["de-2"]}}`: "used twice",
		`{"id":"0000000a","tag":"de-1","source":{"tags":["de-2"]}}`:                                                     "used twice",
		`{"id":"0000000a","tag":"a/b","source":{"tags":["de-2"]}}`:                                                      "usable tag",
		`{"id":"0000000a","tag":"g","source":{"tags":[]}}`:                                                              "no members",
		`{"id":"0000000a","tag":"g","source":{"tags":["de-1"]}},{"id":"0000000b","tag":"h","source":{"tags":["g"]}}`:    "another group",
		`{"id":"0000000a","tag":"g","source":{"tags":"de-1"}}`:                                                          "exits:",
	} {
		err := checkExitEntries(out + entries + `]}`)
		if want == "" && err != nil || want != "" && (err == nil || !strings.Contains(err.Error(), want)) {
			t.Errorf("%s: %v, want %q", entries, err, want)
		}
	}
	if err := checkExitEntries(`{"outbounds":"left to the other checks"}`); err != nil {
		t.Error(err)
	}
}

func TestDueForSpeed(t *testing.T) {
	now := time.Now()
	stats := func(tested time.Duration, ok bool) *memberStats {
		m := &memberStats{speedAt: now.Add(-tested)}
		for i := range 5 {
			m.add(exitSample{at: now.Add(time.Duration(i-5) * time.Second), ok: ok, ms: 50})
		}
		return m
	}
	exitWatcher.selectors["speedtst"] = &exitSelector{members: map[string]*memberStats{"a": stats(time.Hour, true), "b": stats(8*time.Hour, true), "dead": stats(99*time.Hour, false)}}
	defer delete(exitWatcher.selectors, "speedtst")
	subs := []subExit{{Exit: Exit{ID: "speedtst", Tag: "de"}}}
	users := map[string]string{"de/a": "u1", "de/b": "u2", "de/dead": "u3"}
	if _, key, user := dueForSpeed(subs, users, now); key != "b" || user != "u2" {
		t.Error("the living one that waited longest:", key, user)
	}
	delete(users, "de/b")
	if _, key, _ := dueForSpeed(subs, users, now); key != "" {
		t.Error("nothing is due:", key)
	}
	if got := probeUsers(&xray.Config{RouterConfig: []byte(`{"rules":[{"ruleTag":"` + exitProbeTag + `-0","user":["~probe0"],"outboundTag":"de/a"},{"user":["x"],"outboundTag":"de/b"}]}`)}); len(got) != 1 || got["de/a"] != "~probe0" {
		t.Error(got)
	}
}

func TestScriptRefusesGroups(t *testing.T) {
	bin := t.TempDir()
	t.Setenv("XUI_BIN_FOLDER", bin)
	if err := os.WriteFile(filepath.Join(bin, "routing.lua"), []byte("function HandleRoute() end"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := database.InitDB(filepath.Join(t.TempDir(), "x.db")); err != nil {
		t.Fatal(err)
	}
	const group = `{"outbounds":[{"tag":"de-1"}],"routing":{"script":"routing.lua"},"exits":[{"id":"0000000a","tag":"g","source":{"tags":["de-1"]}}]}`
	if err := (&XraySettingService{}).CheckXrayConfig(group); !errors.Is(err, errExitScript) {
		t.Error(err)
	}
	// stored by an older version: other changes to it must still be possible
	if err := (&SettingService{}).saveSetting("xrayTemplateConfig", group); err != nil {
		t.Fatal(err)
	}
	if err := (&XraySettingService{}).CheckXrayConfig(group); errors.Is(err, errExitScript) {
		t.Error("a stored one is refused")
	}
}
