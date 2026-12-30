package xray

import "testing"

// An inbound and an outbound with one tag must not overwrite each other's counters.
func TestTrafficSharedTag(t *testing.T) {
	m := map[string]*Traffic{}
	for _, s := range []struct {
		direction string
		value     int64
	}{{"inbound", 100}, {"outbound", 40}} {
		processTraffic([]string{"", s.direction, "proxy", "uplink"}, s.value, m)
	}
	if len(m) != 2 {
		t.Fatal("merged directions", len(m))
	}
	for _, x := range m {
		if x.IsInbound && x.Up != 100 || x.IsOutbound && x.Up != 40 {
			t.Fatal("wrong direction", *x)
		}
	}
}
