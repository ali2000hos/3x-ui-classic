package service

import (
	"testing"
	"time"
)

// feed plays one sample per member every 12 seconds and returns the member in use.
func feed(e *exitSelector, start time.Time, current string, d time.Duration, ms map[string]float64) (string, time.Time, []string) {
	var moves []string
	now := start
	for ; now.Sub(start) < d; now = now.Add(12 * time.Second) {
		for key, v := range ms {
			e.stats(key).add(exitSample{at: now, ok: v > 0, ms: v})
		}
		if next, better := e.next(now, current, time.Time{}); next != current {
			if better {
				e.moved(now)
			}
			moves, current = append(moves, now.Sub(start).String()+" "+next), next
		}
	}
	return current, now, moves
}

func TestExitSelector(t *testing.T) {
	start := time.Unix(1_800_000_000, 0)
	e := &exitSelector{}

	// a little better is no reason to move, however long it lasts
	current, now, moves := feed(e, start, "a", time.Hour, map[string]float64{"a": 100, "b": 90})
	if len(moves) != 0 {
		t.Fatal("moved for nothing:", moves)
	}
	// much better: after five steady minutes, once
	current, now, moves = feed(e, now, current, 20*time.Minute, map[string]float64{"a": 300, "b": 90})
	if len(moves) != 1 || current != "b" {
		t.Fatal(moves)
	}
	if at, _ := time.ParseDuration(moves[0][:len(moves[0])-2]); at < exitSteady {
		t.Fatal("too early:", at)
	}
	// the other way round at once: the cooldown holds it for the rest of half an hour
	current, now, moves = feed(e, now, current, 10*time.Minute, map[string]float64{"a": 90, "b": 300})
	if len(moves) != 0 {
		t.Fatal("no change within the cooldown:", moves)
	}
	// dead: the second failure moves it, cooldown or not
	current, now, moves = feed(e, now, current, time.Minute, map[string]float64{"a": 90, "b": 0})
	if len(moves) != 1 || moves[0] != "12s a" {
		t.Fatal("a dead member must be left at once:", moves)
	}
	// everything fails: the server is offline, nothing moves
	current, now, moves = feed(e, now, current, 10*time.Minute, map[string]float64{"a": 0, "b": 0})
	if len(moves) != 0 {
		t.Fatal("moved while offline:", moves)
	}
	// both are back: no reason to move either
	if _, _, moves = feed(e, now, current, 4*time.Minute, map[string]float64{"a": 90, "b": 90}); len(moves) != 0 {
		t.Fatal("moved after coming back:", moves)
	}
}

func TestExitScorePrefersStability(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	fast, steady := &memberStats{mbps: 100}, &memberStats{mbps: 60}
	for i := range exitWindow {
		fast.add(exitSample{at: now, ok: i%7 != 0, ms: 60})
		steady.add(exitSample{at: now, ok: true, ms: 90})
	}
	if fast.score(true) >= steady.score(true) {
		t.Fatal("a fast member that fails now and then must lose:", fast.score(true), steady.score(true))
	}
	if (&memberStats{}).score(false) != 0 || (&memberStats{}).alive(now) {
		t.Fatal("nothing measured, nothing known")
	}
	e := &exitSelector{members: map[string]*memberStats{"a": fast, "b": steady}}
	if e.keep([]string{"a"}); e.members["b"] != nil {
		t.Fatal("a member that left the subscription is still known")
	}
}

func TestExitDecisions(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	set := func(at time.Time, mbps float64, tested bool, ok ...bool) *memberStats {
		m := &memberStats{mbps: mbps}
		if tested {
			m.speedAt = now
		}
		for _, o := range ok {
			m.add(exitSample{at: at, ok: o, ms: 100})
		}
		return m
	}
	// one member without a speed test: latency decides for all, so 1 against 100 Mbps is a tie
	e := &exitSelector{members: map[string]*memberStats{"a": set(now, 1, true, true), "b": set(now, 100, true, true), "c": set(now, 0, false, true)}}
	if e.next(now, "a", time.Time{}); !e.members["b"].lead.IsZero() {
		t.Error("compared by two measures")
	}
	delete(e.members, "c")
	if e.next(now, "a", time.Time{}); e.members["b"].lead.IsZero() {
		t.Error("speed decides when all were tested")
	}
	// the speed test of the one in use does not work: no reason to leave it
	e = &exitSelector{members: map[string]*memberStats{"a": set(now, 0, true, true), "b": set(now, 100, true, true)}}
	if e.next(now, "a", time.Time{}); !e.members["b"].lead.IsZero() {
		t.Error("a broken test moves people")
	}
	// a proposal that was not carried out starts no pause
	e.members["b"].lead = now.Add(-time.Hour)
	e.members["a"].mbps = 1
	for range 2 {
		if key, better := e.next(now, "a", time.Time{}); key != "b" || !better {
			t.Error(key, better)
		}
	}
	// one that has only just become the best did not lead for five minutes
	e.members["c"] = set(now, 1000, true, true)
	if key, _ := e.next(now, "a", time.Time{}); key != "b" {
		t.Error("the time of one member counted for another:", key)
	}
	// a replacement must have answered just now
	e = &exitSelector{members: map[string]*memberStats{"a": set(now, 0, false, false, false), "b": set(now.Add(-4*time.Minute), 0, false, true), "c": set(now, 0, false, true, false, true)}}
	if key, _ := e.next(now, "a", now.Add(-time.Second)); key != "c" {
		t.Error("an old answer says nothing:", key)
	}
}
