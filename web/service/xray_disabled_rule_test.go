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
