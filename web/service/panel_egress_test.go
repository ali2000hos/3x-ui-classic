package service

import (
	"strings"
	"testing"

	"github.com/mhsanaei/3x-ui/v2/util/json_util"
	"github.com/mhsanaei/3x-ui/v2/xray"
)

func TestInjectPanelEgress(t *testing.T) {
	newConfig := func() *xray.Config {
		return &xray.Config{
			InboundConfigs:  []xray.InboundConfig{{Tag: "api", Port: panelEgressPort}},
			OutboundConfigs: json_util.RawMessage(`[{"tag":"direct"},{"tag":"warp"}]`),
			RouterConfig:    json_util.RawMessage(`{"balancers":[{"tag":"bal"}],"rules":[{"type":"field","outboundTag":"direct","network":"tcp"}]}`),
		}
	}
	for _, tag := range []string{"", "gone"} {
		config := newConfig()
		injectPanelEgress(config, tag)
		if len(config.InboundConfigs) != 1 || !config.Equals(newConfig()) {
			t.Fatalf("%q changes nothing", tag)
		}
	}
	for tag, key := range map[string]string{"warp": "outboundTag", "bal": "balancerTag"} {
		config := newConfig()
		injectPanelEgress(config, tag)
		if len(config.InboundConfigs) != 2 || config.InboundConfigs[1].Port != panelEgressPort+1 {
			t.Fatal(tag, config.InboundConfigs)
		}
		want := `"rules":[{"` // the panel rule comes first
		routing := string(config.RouterConfig)
		first := routing[strings.Index(routing, want)+len(want)-1:]
		first = first[:strings.Index(first, "}")]
		if !strings.Contains(first, `"`+key+`":"`+tag+`"`) || !strings.Contains(first, panelEgressTag) {
			t.Fatal(routing)
		}
	}
}
