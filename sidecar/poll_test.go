package sidecar

import (
	"context"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

func TestPollIsBounded(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var busy, most, calls atomic.Int32
		start := time.Now()
		Poll(make([]int, 100), func(ctx context.Context, _ int) {
			calls.Add(1)
			if n := busy.Add(1); n > most.Load() {
				most.Store(n)
			}
			defer busy.Add(-1)
			select {
			case <-ctx.Done():
			case <-time.After(1500 * time.Millisecond):
			}
		})
		if time.Since(start) != pollLimit || most.Load() != pollers || calls.Load() != 100 {
			t.Fatal(time.Since(start), most.Load(), calls.Load())
		}
	})
}
