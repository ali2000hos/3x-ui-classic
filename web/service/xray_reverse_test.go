package service

import (
	"encoding/json"
	"testing"

	"github.com/mhsanaei/3x-ui/v2/logger"
	"github.com/mhsanaei/3x-ui/v2/xray"
	"github.com/op/go-logging"
)

func TestDropLegacyReverse(t *testing.T) {
	logger.InitLogger(logging.ERROR)
	for in, want := range map[string]string{
		`{"bridges":[{"tag":"b","domain":"d"}]}`: "",
		`{}`:                                     "",
		`null`:                                   "null",
		"":                                       "",
	} {
		config := &xray.Config{Reverse: []byte(in)}
		dropLegacyReverse(config)
		if got := string(config.Reverse); got != want {
			t.Errorf("%q: got %q, want %q", in, got, want)
		}
	}
}

func TestDeadPortalBalancerFailsClosed(t *testing.T) {
	config := &xray.Config{
		Reverse:         []byte(`{"portals":[{"tag":"portal-1","domain":"d"}]}`),
		OutboundConfigs: []byte(`[{"tag":"direct"},{"tag":"proxy-a"}]`),
		RouterConfig: []byte(`{"balancers":[{"tag":"dead","selector":["portal"]},{"tag":"live","selector":["portal","proxy"]}],` +
			`"rules":[{"balancerTag":"dead"},{"balancerTag":"live"}]}`),
	}
	dropLegacyReverse(config)
	var routing struct{ Rules []map[string]string }
	if err := json.Unmarshal(config.RouterConfig, &routing); err != nil {
		t.Fatal(err)
	}
	if routing.Rules[0]["outboundTag"] != "portal-1" || routing.Rules[0]["balancerTag"] != "" {
		t.Errorf("dead balancer rule: %v", routing.Rules[0])
	}
	if routing.Rules[1]["balancerTag"] != "live" {
		t.Errorf("live balancer rule changed: %v", routing.Rules[1])
	}
}
