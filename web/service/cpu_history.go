package service

import "time"

const (
	cpuRawSamples    = 9000        // 2 s samples, about 5 hours
	cpuMinuteSamples = 7 * 24 * 60 // one-minute averages, 7 days
)

// minuteAverage folds the 2 s samples into one value per minute for the long ranges.
type minuteAverage struct {
	minute int64
	sum    float64
	n      int
	done   []CPUSample
}

func (m *minuteAverage) add(t int64, v float64) {
	minute := t - t%60
	if m.n > 0 && minute != m.minute {
		m.done = append(m.done, CPUSample{T: m.minute, Cpu: m.sum / float64(m.n)})
		if len(m.done) > cpuMinuteSamples {
			m.done = m.done[len(m.done)-cpuMinuteSamples:]
		}
		m.sum, m.n = 0, 0
	}
	m.minute = minute
	m.sum += v
	m.n++
}

// samples returns the finished minutes and the running one.
func (m *minuteAverage) samples() []CPUSample {
	out := append([]CPUSample(nil), m.done...)
	if m.n > 0 {
		out = append(out, CPUSample{T: m.minute, Cpu: m.sum / float64(m.n)})
	}
	return out
}

// historyFor picks the finest samples that reach back over span. Called with s.mu held.
func (s *ServerService) historyFor(span time.Duration) []CPUSample {
	if span <= cpuRawSamples*2*time.Second {
		return append([]CPUSample(nil), s.cpuHistory...)
	}
	return s.cpuMinutes.samples()
}
