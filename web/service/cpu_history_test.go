package service

import (
	"testing"
	"time"
)

func TestCpuHistoryReachesDays(t *testing.T) {
	s := &ServerService{}
	start := time.Now().Add(-6 * 24 * time.Hour)
	for at := start; at.Before(time.Now()); at = at.Add(30 * time.Second) {
		s.AppendCpuSample(at, 10)
	}
	week := s.AggregateCpuHistory(10080, 60)
	if len(week) < 50 || week[0]["t"].(int64) > start.Add(3*time.Hour).Unix() || week[0]["cpu"].(float64) != 10 {
		t.Error("7 days:", len(week), week[0])
	}
	if recent := s.AggregateCpuHistory(2, 60); len(recent) == 0 || len(recent) > 60 {
		t.Error("2 minutes:", len(recent))
	}
	if len(s.cpuHistory) != cpuRawSamples || len(s.cpuMinutes.done) > cpuMinuteSamples {
		t.Error("kept:", len(s.cpuHistory), len(s.cpuMinutes.done))
	}
}
