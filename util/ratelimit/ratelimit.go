// Package ratelimit counts events per key in fixed windows.
package ratelimit

import (
	"sync"
	"time"
)

// maxKeys bounds the memory a flood of addresses or usernames can take.
const maxKeys = 10000

// Limiter allows so many events of one key per window. A nil Limiter allows everything.
type Limiter struct {
	mu     sync.Mutex
	max    int
	window time.Duration
	now    func() time.Time
	seen   map[string]*count
}

type count struct {
	n     int
	until time.Time
}

// New returns nil, which limits nothing, when max is not positive.
func New(max int, window time.Duration) *Limiter {
	if max <= 0 {
		return nil
	}
	return &Limiter{max: max, window: window, now: time.Now, seen: map[string]*count{}}
}

// Allow records an event and reports whether it is within the limit. The window runs from
// the first event, so refused events do not extend it.
func (l *Limiter) Allow(key string) bool {
	if l == nil {
		return true
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	c := l.seen[key]
	if c == nil || !now.Before(c.until) {
		if c == nil && len(l.seen) >= maxKeys {
			l.evict(now)
		}
		c = &count{until: now.Add(l.window)}
		l.seen[key] = c
	}
	if c.n >= l.max {
		return false
	}
	c.n++
	return true
}

// evict drops the finished windows, or any one key when all are running.
func (l *Limiter) evict(now time.Time) {
	for key, c := range l.seen {
		if !now.Before(c.until) {
			delete(l.seen, key)
		}
	}
	for key := range l.seen {
		if len(l.seen) < maxKeys {
			break
		}
		delete(l.seen, key)
	}
}

// Reset forgets a key.
func (l *Limiter) Reset(key string) {
	if l == nil {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	delete(l.seen, key)
}
