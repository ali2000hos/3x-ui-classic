package service

import (
	"cmp"
	"math"
	"slices"
	"time"
)

// Which member of an exit carries the traffic. Stability counts more than speed: a dead
// member is left at once, a better one is only taken after a long, steady lead.
const (
	exitWindow   = 20               // samples a member is judged by
	exitDeadRuns = 2                // failures in a row that make a member dead
	exitLead     = 1.2              // how much better another member has to be
	exitSteady   = 5 * time.Minute  // for how long without a break
	exitCooldown = 30 * time.Minute // between two changes for a better one
	exitFresh    = 15 * time.Minute // older measurements do not support a change
)

type exitSample struct {
	at time.Time
	ok bool
	ms float64
}

type memberStats struct {
	samples []exitSample
	mbps    float64 // last speed test, 0 before the first
	speedAt time.Time
	lead    time.Time // since when it is clearly better than the one in use, zero when it is not
}

func (m *memberStats) add(s exitSample) {
	m.samples = append(m.samples, s)
	if len(m.samples) > exitWindow {
		m.samples = m.samples[len(m.samples)-exitWindow:]
	}
}

func (m *memberStats) failedInARow() (n int) {
	for i := len(m.samples) - 1; i >= 0 && !m.samples[i].ok; i-- {
		n++
	}
	return n
}

func (m *memberStats) alive(now time.Time) bool {
	last := len(m.samples) - 1
	return last >= 0 && m.samples[last].ok && now.Sub(m.samples[last].at) < exitFresh
}

// quality returns loss (0 to 1), the median latency and how far samples stray from it.
func (m *memberStats) quality() (loss, median, jitter float64) {
	var times []float64
	for _, s := range m.samples {
		if s.ok {
			times = append(times, s.ms)
		}
	}
	if len(times) == 0 {
		return 1, 0, 0
	}
	slices.Sort(times)
	median = times[len(times)/2]
	for _, t := range times {
		jitter += math.Abs(t-median) / float64(len(times))
	}
	return 1 - float64(len(times))/float64(len(m.samples)), median, jitter
}

// score compares members. With speed is false when one of the compared members has no
// speed test yet, then latency decides.
func (m *memberStats) score(withSpeed bool) float64 {
	loss, median, jitter := m.quality()
	if loss == 1 {
		return 0
	}
	worth := 1000 / (median + 50) // 50 ms, so that 5 and 15 ms are nearly the same
	if withSpeed {
		worth = m.mbps * math.Sqrt(worth)
	}
	return worth * math.Pow(1-loss, 6) / (1 + jitter/(median+50))
}

// exitSelector decides for one exit. It is only told what was measured, never the clock.
type exitSelector struct {
	members map[string]*memberStats
	changed time.Time // last change for a better member
	order   []string  // a list in this order decides, not quality; nil without one
}

func (e *exitSelector) stats(key string) *memberStats {
	if e.members == nil {
		e.members = map[string]*memberStats{}
	}
	if e.members[key] == nil {
		e.members[key] = &memberStats{}
	}
	return e.members[key]
}

// keep forgets members that left the subscription.
func (e *exitSelector) keep(keys []string) {
	for key := range e.members {
		if !slices.Contains(keys, key) {
			delete(e.members, key)
		}
	}
}

// bySpeed tells whether speed can decide: only when every living member was tested and the
// one in use has a result. A test that does not work must not move anybody.
func (e *exitSelector) bySpeed(now time.Time, current string) bool {
	for key, m := range e.members {
		if m.alive(now) && (m.speedAt.IsZero() || key == current && m.mbps == 0) {
			return false
		}
	}
	return true
}

// best only counts members that were looked at since a moment, which matters when the one in
// use just failed.
func (e *exitSelector) best(now time.Time, except string, speed bool, since time.Time) string {
	best, top := "", 0.0
	for key, m := range e.members {
		if key == except || !m.alive(now) || m.samples[len(m.samples)-1].at.Before(since) {
			continue
		}
		if s := m.score(speed); s > top || s == top && key < best {
			best, top = key, s
		}
	}
	if best == "" && speed {
		return e.best(now, except, false, since)
	}
	return best
}

// next returns the member to use, current when nothing should change, and whether it is
// only better. When everything fails, the server itself is probably offline: the choice stays.
func (e *exitSelector) next(now time.Time, current string, since time.Time) (key string, better bool) {
	using := e.stats(current)
	if e.order != nil {
		return e.nextInOrder(now, current, since)
	}
	if using.failedInARow() >= exitDeadRuns {
		e.forgetLeads()
		return cmp.Or(e.best(now, current, e.bySpeed(now, ""), since), current), false
	}
	speed := e.bySpeed(now, current)
	key = current
	for other, m := range e.members {
		if other == current || !using.alive(now) || !m.alive(now) || m.score(speed) < exitLead*using.score(speed) {
			m.lead = time.Time{}
			continue
		}
		if m.lead.IsZero() {
			m.lead = now
		}
		if now.Sub(m.lead) < exitSteady || now.Sub(e.changed) < exitCooldown {
			continue
		}
		if s, top := m.score(speed), e.members[key].score(speed); key == current || s > top || s == top && other < key {
			key = other
		}
	}
	return key, key != current
}

// nextInOrder leaves a dead member for the first one that works, and goes back to an earlier
// one when that has worked for a while. The pause after going back keeps a first choice that
// comes and goes from cutting people off every few minutes.
func (e *exitSelector) nextInOrder(now time.Time, current string, since time.Time) (key string, better bool) {
	dead := e.stats(current).failedInARow() >= exitDeadRuns
	key = current
	for i, other := range e.order {
		m := e.stats(other)
		switch {
		case other == current || !m.alive(now):
			m.lead = time.Time{}
		case m.lead.IsZero():
			m.lead = now
		}
		if key != current || other == current || !m.alive(now) || dead && m.samples[len(m.samples)-1].at.Before(since) {
			continue
		}
		if dead || i < slices.Index(e.order, current) {
			key = other
		}
	}
	if dead {
		e.forgetLeads()
		return key, false
	}
	// only the first that works counts: moving to a later one now would delay it by the pause
	if key != current && (now.Sub(e.stats(key).lead) < exitSteady || now.Sub(e.changed) < exitCooldown) {
		key = current
	}
	return key, key != current
}

func (e *exitSelector) forgetLeads() {
	for _, m := range e.members {
		m.lead = time.Time{}
	}
}

// moved starts the pause after a change for a better member that worked.
func (e *exitSelector) moved(now time.Time) {
	e.forgetLeads()
	e.changed = now
}
