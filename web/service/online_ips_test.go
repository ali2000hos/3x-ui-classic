package service

import (
	"strings"
	"testing"

	"github.com/mhsanaei/3x-ui/v2/util/json_util"
)

func TestTrackOnlineIPs(t *testing.T) {
	for _, policy := range []string{``, `null`, `{}`, `{"levels":{"0":{"statsUserUplink":true,"statsUserOnline":false},"1":{}}}`} {
		if tracksOnlineIPs(json_util.RawMessage(policy)) {
			t.Error("already on:", policy)
		}
		out := trackOnlineIPs(json_util.RawMessage(policy))
		if !tracksOnlineIPs(out) {
			t.Error("not on:", policy, string(out))
		}
		if strings.Contains(policy, "Uplink") && !strings.Contains(string(out), "statsUserUplink") {
			t.Error("lost a setting:", string(out))
		}
	}
}
