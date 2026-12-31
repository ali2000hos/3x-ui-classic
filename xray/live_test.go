package xray

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mhsanaei/3x-ui/v2/config"
	"github.com/mhsanaei/3x-ui/v2/util/json_util"
)

func liveConfig(outbounds, routing, log string) *Config {
	return &Config{
		API:             json_util.RawMessage(`{"services":["HandlerService","RoutingService"]}`),
		LogConfig:       json_util.RawMessage(log),
		OutboundConfigs: json_util.RawMessage(outbounds),
		RouterConfig:    json_util.RawMessage(routing),
	}
}

func TestPlanLiveChange(t *testing.T) {
	const (
		direct  = `{"tag":"direct","protocol":"freedom"}`
		blocked = `{"tag":"blocked","protocol":"blackhole"}`
		socks   = `{"tag":"s","protocol":"socks","settings":{"address":"a","port":1}}`
		rules   = `{"domainStrategy":"AsIs","rules":[]}`
	)
	running := liveConfig("["+direct+","+blocked+"]", rules, `{}`)

	change, err := PlanLiveChange(running, liveConfig("[ "+direct+", "+blocked+" ]", ` {"rules":[], "domainStrategy":"AsIs"}`, `{ }`))
	if err != nil || !change.Empty() {
		t.Fatal("reformatting is not a change:", change, err)
	}
	change, err = PlanLiveChange(running, liveConfig("["+direct+","+socks+"]",
		`{"domainStrategy":"AsIs","rules":[{"outboundTag":"s","port":1}]}`, `{}`))
	if err != nil || len(change.Remove) != 1 || change.Remove[0] != "blocked" || len(change.Add) != 1 || change.Routing == nil {
		t.Fatal(change, err)
	}

	for name, wanted := range map[string]*Config{
		"default outbound": liveConfig("["+blocked+","+direct+"]", rules, `{}`),
		"another section":  liveConfig("["+direct+","+blocked+"]", rules, `{"loglevel":"debug"}`),
		"domain strategy":  liveConfig("["+direct+","+blocked+"]", `{"domainStrategy":"IPOnDemand","rules":[]}`, `{}`),
		"reverse outbound": liveConfig("["+direct+","+blocked+`,{"tag":"r","protocol":"vless","settings":{"reverse":{"tag":"x"}}}]`, rules, `{}`),
		"wireguard":        liveConfig("["+direct+","+blocked+`,{"tag":"w","protocol":"wireguard"}]`, rules, `{}`),
		"untagged":         liveConfig("["+direct+`,{"protocol":"freedom"}]`, rules, `{}`),
	} {
		if _, err := PlanLiveChange(running, wanted); err == nil {
			t.Error("applied live:", name)
		}
	}
	running.API = json_util.RawMessage(`{"services":["HandlerService"]}`)
	wanted := liveConfig("["+direct+","+blocked+"]", `{"domainStrategy":"AsIs","rules":[{"outboundTag":"direct","port":1}]}`, `{}`)
	wanted.API = running.API
	if _, err := PlanLiveChange(running, wanted); err == nil || !strings.Contains(err.Error(), "RoutingService") {
		t.Error("routing without RoutingService:", err)
	}
}

func TestSameOutsideLivePartsSeesRemovedSection(t *testing.T) {
	running := &Config{Geodata: []byte(`{"cron":"0 4 * * *"}`)}
	if err := sameOutsideLiveParts(running, &Config{}); err == nil {
		t.Fatal("removing geodata needs a restart")
	}
}

func TestGeoFilesAreFoundWithoutRouting(t *testing.T) {
	t.Setenv("XRAY_LOCATION_ASSET", "")
	if err := CheckOutbound([]byte(`{"protocol":"freedom"}`)); err != nil || os.Getenv("XRAY_LOCATION_ASSET") != config.GetBinFolderPath() {
		t.Error("an outbound with geoip: needs the folder too:", err)
	}
}

func TestCoreCannotTakeThePanelDown(t *testing.T) {
	if err := CheckOutbound(nil); err == nil {
		t.Error("a panic must become an error")
	}
	core := filepath.Join(t.TempDir(), "xray")
	for script, refused := range map[string]bool{
		"echo 'panic: runtime error: index out of range'; echo 'goroutine 1 [running]:'; exit 2": true,
		"exit 2": false, "exit 0": false, "echo 'Failed to start: x'; exit 23": true,
	} {
		if err := os.WriteFile(core, []byte("#!/bin/sh\n"+script+"\n"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := TestConfig(core, []byte("{}")); errors.Is(err, ErrRefused) != refused {
			t.Error(script, err)
		}
	}
}
