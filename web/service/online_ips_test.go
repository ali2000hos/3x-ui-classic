package service

import (
	"testing"

	"github.com/mhsanaei/3x-ui/v2/util/json_util"
)

func TestTracksOnlineIPs(t *testing.T) {
	for policy, want := range map[string]bool{
		``: false, `null`: false, `{}`: false,
		`{"levels":{"0":{"statsUserUplink":true}}}`: false,
		`{"levels":{"0":{"statsUserOnline":true}}}`: true,
	} {
		if tracksOnlineIPs(json_util.RawMessage(policy)) != want {
			t.Error(policy)
		}
	}
}
