package service

import (
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestHistoryReachesDays(t *testing.T) {
	s := &ServerService{}
	start := time.Now().Add(-6 * 24 * time.Hour)
	for at := start; at.Before(time.Now()); at = at.Add(30 * time.Second) {
		s.AppendStatusSample(at, &Status{Cpu: 10, NetIO: struct {
			Up   uint64 `json:"up"`
			Down uint64 `json:"down"`
		}{Up: 5000}})
	}
	week := s.AggregateHistory("cpu", 10080, 60)
	if len(week) < 50 || week[0]["t"].(int64) > start.Add(3*time.Hour).Unix() || week[0]["v"].(float64) != 10 {
		t.Error("7 days:", len(week), week[0])
	}
	recent := s.AggregateHistory("netUp", 2, 60)
	if len(recent) == 0 || len(recent) > 60 || recent[0]["v"].(float64) != 5000 {
		t.Error("2 minutes:", recent)
	}
	cpu := s.history["cpu"]
	if len(cpu.raw) != rawSamples || len(cpu.minutes.done) > minuteSamples {
		t.Error("kept:", len(cpu.raw), len(cpu.minutes.done))
	}
}

func TestXrayMetricsHistory(t *testing.T) {
	body := `{"memstats":{"HeapAlloc":1000,"Sys":2000,"NumGC":1,"PauseNs":[7]},
		"observatory":{"a":{"alive":true,"delay":120,"outbound_tag":"a"},"b":{"delay":99999999,"outbound_tag":"b"}}}`
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Write([]byte(body))
	}))
	defer server.Close()
	template := `{"metrics":{"listen":"` + strings.TrimPrefix(server.URL, "http://") + `"}}`

	s := &ServerService{}
	s.recordXrayMetrics(time.Now(), template)
	for name, want := range map[string]float64{"xrHeap": 1000, "xrSys": 2000, "xrPause": 7, "obs.a": 120} {
		if got := s.AggregateHistory(name, 2, 60); len(got) != 1 || got[0]["v"].(float64) != want {
			t.Error(name, got)
		}
	}
	if o := s.Observatory(); len(o) != 2 || o[0].Tag != "a" || o[1].Alive {
		t.Error("observatory:", o)
	}
	if slices.Contains(s.HistoryMetrics(), "obs.b") {
		t.Error("a dead outbound has no delay")
	}
	body = `{"observatory":{}}`
	s.recordXrayMetrics(time.Now(), template)
	if slices.Contains(s.HistoryMetrics(), "obs.a") {
		t.Error("removed outbound is still charted")
	}
	s.recordXrayMetrics(time.Now(), `{}`)
	if len(s.Observatory()) != 0 {
		t.Error("no listener")
	}
}

func TestLXCUnavailableMetricsAreNotHostSamples(t *testing.T) {
	var s ServerService
	s.AppendStatusSample(time.Unix(1, 0), &Status{Cpu: 50})
	s.AppendStatusSample(time.Unix(2, 0), &Status{ResourceScope: "lxc", UnavailableMetrics: []string{"cpu", "swap"}})
	if s.history["cpu"] != nil || s.history["swap"] != nil {
		t.Fatal("host data in container history")
	}
	s.AppendStatusSample(time.Unix(3, 0), &Status{ResourceScope: "lxc", Cpu: 42})
	if s.history["cpu"].raw[0].V != 42 {
		t.Fatal("container sample missing")
	}
}
