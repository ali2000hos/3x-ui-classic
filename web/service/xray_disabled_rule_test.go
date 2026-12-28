package service

import (
	"testing"

	"github.com/mhsanaei/3x-ui/v2/util/json_util"
	"github.com/mhsanaei/3x-ui/v2/xray"
)

func TestDropDisabledRules(t *testing.T) {
	config := &xray.Config{RouterConfig: json_util.RawMessage(
		`{"domainStrategy":"AsIs","rules":[{"outboundTag":"a","enabled":false},{"outboundTag":"b"},{"outboundTag":"c","enabled":true}]}`)}
	dropDisabledRules(config)
	want := `{"domainStrategy":"AsIs","rules":[{"outboundTag":"b"},{"outboundTag":"c","enabled":true}]}`
	if got := string(config.RouterConfig); got != want {
		t.Fatalf("got %s", got)
	}

	// nothing switched off: the config stays byte for byte, so the core is not restarted
	same := "{ \"rules\": [ {\"outboundTag\":\"b\"} ] }"
	config.RouterConfig = json_util.RawMessage(same)
	dropDisabledRules(config)
	if string(config.RouterConfig) != same {
		t.Fatalf("rewritten: %s", config.RouterConfig)
	}
}

func TestCheckObservatories(t *testing.T) {
	ok := &xray.Config{
		Observatory:      json_util.RawMessage(`{"probeInterval":"1m30s"}`),
		BurstObservatory: json_util.RawMessage(`{"pingConfig":{"interval":"10s","timeout":"5s"}}`),
	}
	if err := checkObservatories(ok); err != nil {
		t.Fatal(err)
	}
	if err := checkObservatories(&xray.Config{}); err != nil {
		t.Fatal(err)
	}
	bad := &xray.Config{BurstObservatory: json_util.RawMessage(`{"pingConfig":{"timeout":"5"}}`)}
	if checkObservatories(bad) == nil {
		t.Fatal("a duration without a unit passed")
	}
	// only the observatory changed: the core must still be restarted
	if (&xray.Config{}).Equals(ok) {
		t.Fatal("observatory not compared")
	}
}
