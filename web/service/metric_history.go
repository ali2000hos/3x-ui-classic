package service

import (
	"slices"
	"strings"
	"time"
)

const (
	rawSamples    = 9000        // 2 s samples, about 5 hours
	minuteSamples = 7 * 24 * 60 // one-minute averages, 7 days
	rawSpan       = rawSamples * 2 * time.Second
	obsPrefix     = "obs." // series of one outbound's observatory delay
)

// MetricSample is one point of a history series.
type MetricSample struct {
	T int64 // unix seconds
	V float64
}

// minuteAverage folds the samples into one value per minute for the long ranges.
type minuteAverage struct {
	minute int64
	sum    float64
	n      int
	done   []MetricSample
}

func (m *minuteAverage) add(t int64, v float64) {
	minute := t - t%60
	if m.n > 0 && minute != m.minute {
		m.done = append(m.done, MetricSample{T: m.minute, V: m.sum / float64(m.n)})
		if len(m.done) > minuteSamples {
			m.done = m.done[len(m.done)-minuteSamples:]
		}
		m.sum, m.n = 0, 0
	}
	m.minute = minute
	m.sum += v
	m.n++
}

// samples returns the finished minutes and the running one.
func (m *minuteAverage) samples() []MetricSample {
	out := append([]MetricSample(nil), m.done...)
	if m.n > 0 {
		out = append(out, MetricSample{T: m.minute, V: m.sum / float64(m.n)})
	}
	return out
}

// series keeps one metric in memory; nothing is stored, a restart starts over.
type series struct {
	raw     []MetricSample
	minutes minuteAverage
}

// addSample records v under name. Called with s.mu held.
func (s *ServerService) addSample(name string, t time.Time, v float64) {
	if s.history == nil {
		s.history = map[string]*series{}
	}
	h := s.history[name]
	if h == nil {
		h = &series{}
		s.history[name] = h
	}
	p := MetricSample{T: t.Unix(), V: v}
	h.minutes.add(p.T, v)
	if n := len(h.raw); n > 0 && h.raw[n-1].T == p.T {
		h.raw[n-1] = p
	} else {
		h.raw = append(h.raw, p)
	}
	if len(h.raw) > rawSamples {
		h.raw = h.raw[len(h.raw)-rawSamples:]
	}
}

// AppendStatusSample records the system metrics of one status reading.
func (s *ServerService) AppendStatusSample(t time.Time, status *Status) {
	s.mu.Lock()
	defer s.mu.Unlock()
	percent := func(current, total uint64) float64 {
		if total == 0 {
			return 0
		}
		return float64(current) / float64(total) * 100
	}
	if s.metricScope != status.ResourceScope {
		delete(s.history, "cpu")
		delete(s.history, "swap")
		s.metricScope = status.ResourceScope
	}
	if !slices.Contains(status.UnavailableMetrics, "cpu") {
		s.addSample("cpu", t, status.Cpu)
	}
	s.addSample("mem", t, percent(status.Mem.Current, status.Mem.Total))
	if !slices.Contains(status.UnavailableMetrics, "swap") {
		s.addSample("swap", t, percent(status.Swap.Current, status.Swap.Total))
	}
	s.addSample("netUp", t, float64(status.NetIO.Up))
	s.addSample("netDown", t, float64(status.NetIO.Down))
	s.addSample("tcp", t, float64(status.TcpCount))
	s.addSample("udp", t, float64(status.UdpCount))
	if len(status.Loads) > 0 {
		s.addSample("load", t, status.Loads[0])
	}
}

// HistoryMetrics lists the series that can be charted.
func (s *ServerService) HistoryMetrics() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	names := make([]string, 0, len(s.history))
	for name := range s.history {
		names = append(names, name)
	}
	slices.Sort(names)
	return names
}

// dropObservatorySeries forgets outbounds the observatory no longer reports. Called with s.mu held.
func (s *ServerService) dropObservatorySeries(keep map[string]ObservatoryStatus) {
	for name := range s.history {
		if tag, ok := strings.CutPrefix(name, obsPrefix); ok {
			if _, found := keep[tag]; !found {
				delete(s.history, name)
			}
		}
	}
}

// AggregateHistory returns up to maxPoints averaged buckets of size bucketSeconds of one series.
func (s *ServerService) AggregateHistory(name string, bucketSeconds int, maxPoints int) []map[string]any {
	out := []map[string]any{}
	if bucketSeconds <= 0 || maxPoints <= 0 {
		return out
	}
	span := time.Duration(bucketSeconds*maxPoints) * time.Second
	var samples []MetricSample
	s.mu.Lock()
	if h := s.history[name]; h != nil {
		// the finest samples that reach back over the span
		if span <= rawSpan {
			samples = slices.Clone(h.raw)
		} else {
			samples = h.minutes.samples()
		}
	}
	s.mu.Unlock()

	cutoff := time.Now().Add(-span).Unix()
	size := int64(bucketSeconds)
	var bucket int64
	var sum float64
	var n int
	flush := func() {
		if n > 0 {
			out = append(out, map[string]any{"t": bucket, "v": sum / float64(n)})
			sum, n = 0, 0
		}
	}
	for _, p := range samples { // ascending
		if p.T < cutoff {
			continue
		}
		if b := p.T / size * size; b != bucket {
			flush()
			bucket = b
		}
		sum += p.V
		n++
	}
	flush()
	if len(out) > maxPoints {
		out = out[len(out)-maxPoints:]
	}
	return out
}
