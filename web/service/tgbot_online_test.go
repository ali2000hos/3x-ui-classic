package service

import (
	"slices"
	"testing"

	"github.com/mhsanaei/3x-ui/v2/database/model"
	"github.com/mhsanaei/3x-ui/v2/xray"
)

func TestOnlineLabels(t *testing.T) {
	inbounds := []*model.Inbound{{Remark: "de", ClientStats: []xray.ClientTraffic{{Email: "a"}}}}
	if got := onlineLabels([]string{"a", "b"}, inbounds); !slices.Equal(got, []string{"a - de", "b"}) {
		t.Error(got)
	}
}
