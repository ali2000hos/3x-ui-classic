package coremgr

import (
	"testing"
	"time"
)

func TestGostAggregate(t *testing.T) {
	const text = `gost_services{host="local"} 1
gost_service_transfer_output_bytes_total{service="svc",client="a"} 1.25e+02
gost_service_transfer_output_bytes_total{client="b",service="svc"} 10
gost_service_transfer_output_bytes_total{service="other"} 99
gost_service_transfer_output_bytes_total{notservice="svc"} 99
gost_service_requests_in_flight{service="svc"} 2
`
	if got := parseGostMetrics("svc", text); got != (GostStats{Name: "svc", Available: true, Output: 135, Active: 2}) {
		t.Fatalf("%+v", got)
	}
	for _, v := range []string{"-1", "NaN", "+Inf", "1e60", "bad"} {
		if parseGostMetrics("svc", text+`gost_service_requests_total{service="svc"} `+v).Available {
			t.Fatal(v)
		}
	}
	if parseGostMetrics("svc", "gost_services{} invalid").Available {
		t.Fatal("invalid metric accepted")
	}
}

func TestBoundedCoreRetry(t *testing.T) {
	var c child
	for n := 1; n < maxStartFailures; n++ {
		start := time.Now()
		c.failed("failed")
		if c.retry.Before(start.Add(time.Second << n)) {
			t.Fatal(n)
		}
	}
	for range 100 {
		start := time.Now()
		c.failed("failed")
		if c.retry.Before(start.Add(slowRetry)) || !c.attempted {
			t.Fatal("not slowed down")
		}
		if len(c.events) != maxStartFailures {
			t.Fatal("a slow retry pushed older events out", c.events)
		}
		c.event("started 1")
	}
	c.stop()
	if c.failures != 0 || c.attempted {
		t.Fatal("manual stop should reset failures")
	}
}
