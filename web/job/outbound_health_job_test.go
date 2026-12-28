package job

import (
	"encoding/json"
	"slices"
	"testing"
)

func TestOutboundTracker(t *testing.T) {
	tracker := outboundTracker{}
	observe := func(payload string) (down, up []string) {
		statuses := map[string]outboundStatus{}
		if err := json.Unmarshal([]byte(payload), &statuses); err != nil {
			t.Fatal(err)
		}
		return tracker.observe(statuses, 2)
	}
	check := func(payload string, wantDown, wantUp []string) {
		t.Helper()
		down, up := observe(payload)
		if !slices.Equal(down, wantDown) || !slices.Equal(up, wantUp) {
			t.Fatalf("%s: down %v up %v", payload, down, up)
		}
	}
	// observatory: the core omits "alive" when false
	check(`{"a":{"outbound_tag":"a","last_try_time":1}}`, nil, nil)
	check(`{"a":{"outbound_tag":"a","last_try_time":1}}`, nil, nil)
	check(`{"a":{"outbound_tag":"a","last_try_time":2}}`, []string{"a"}, nil)
	check(`{"a":{"outbound_tag":"a","last_try_time":3}}`, nil, nil)
	check(`{"a":{"outbound_tag":"a","last_try_time":4,"alive":true}}`, nil, []string{"a"})
	// burstObservatory: no probe time, a window of samples
	check(`{"b":{"outbound_tag":"b","health_ping":{}}}`, nil, nil)
	check(`{"b":{"outbound_tag":"b","health_ping":{"all":1,"fail":1}}}`, nil, nil)
	check(`{"b":{"outbound_tag":"b","health_ping":{"all":3,"fail":3}}}`, []string{"b"}, nil)
	check(`{"b":{"outbound_tag":"b","alive":true,"health_ping":{"all":3,"fail":2}}}`, nil, []string{"b"})
}
