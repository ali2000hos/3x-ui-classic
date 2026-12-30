package service

import (
	"github.com/mhsanaei/3x-ui/v2/coremgr"
	"testing"
)

func TestRouteQuality(t *testing.T) {
	got := routeQuality(coremgr.ConnectionSnapshot{Stats: []coremgr.ConnectionStats{
		{Name: "hidden", Healthy: true, SuccessRate: 90, LatencyMS: 42, SpeedBPS: 12, Checked: 123},
		{Name: "other", SuccessRate: 50, LatencyMS: 25, Checked: 234}, {},
	}})
	if got["checked"] != 2 || got["healthy"] != 1 || got["last"] != 234 || got["latency"] != 42 || got["success"] != 70 || got["speed"] != 12 || len(got) != 7 {
		t.Fatalf("%v", got)
	}
}
