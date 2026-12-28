package ratelimit

import (
	"strconv"
	"testing"
	"time"
)

func TestLimiter(t *testing.T) {
	var off *Limiter = New(0, time.Minute)
	if !off.Allow("a") {
		t.Fatal("a zero limit is off")
	}
	now := time.Unix(0, 0)
	l := New(2, time.Minute)
	l.now = func() time.Time { return now }
	first, second, third := l.Allow("a"), l.Allow("a"), l.Allow("a")
	if !first || !second || third || !l.Allow("b") {
		t.Fatal("limit of two per key")
	}
	l.Reset("a")
	first, second, third = l.Allow("a"), l.Allow("a"), l.Allow("a")
	if !first || !second || third {
		t.Fatal("reset starts over")
	}
	now = now.Add(time.Minute)
	if !l.Allow("a") {
		t.Fatal("a new window starts over")
	}
	for i := range maxKeys + 10 {
		l.Allow(strconv.Itoa(i))
	}
	if len(l.seen) > maxKeys {
		t.Fatal("keys are not bounded:", len(l.seen))
	}
}
