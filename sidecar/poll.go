package sidecar

import (
	"context"
	"math/rand/v2"
	"slices"
	"sync"
	"time"
)

// pollers and pollLimit bound one pass over the management APIs of all processes.
const pollers, pollLimit = 8, 4 * time.Second

// Poll calls fetch for every item, a few at a time and with one deadline for all.
func Poll[T any](items []T, fetch func(context.Context, T)) {
	ctx, cancel := context.WithTimeout(context.Background(), pollLimit)
	defer cancel()
	items = slices.Clone(items)
	// the ones that never answer must not use up every pass before the same others
	rand.Shuffle(len(items), func(i, j int) { items[i], items[j] = items[j], items[i] })
	next := make(chan T)
	var wg sync.WaitGroup
	for range min(pollers, len(items)) {
		wg.Go(func() {
			for item := range next {
				fetch(ctx, item)
			}
		})
	}
	for _, item := range items {
		next <- item
	}
	close(next)
	wg.Wait()
}
