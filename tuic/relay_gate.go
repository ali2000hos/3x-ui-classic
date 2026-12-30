package tuic

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"time"
)

const (
	relayOpenTimeout     = 10 * time.Second
	maxPendingRelayOpens = 256
)

var ErrRelayQueueFull = errors.New("tuic relay: pending connection limit reached")

var relayGates [relayPortSlots]atomic.Pointer[RelayGate]

// RelayGate admits an inbound's clients to its relay. A client that is not listed yet waits
// for the next Set, so a new account does not fail while the core still learns of it.
type RelayGate struct {
	mu       sync.Mutex
	changed  chan struct{}
	owner    int
	accounts map[string]struct{}
	waiting  int
}

// ManagedRelayGate uses the same bounded slots as the loopback relay ports.
// The owner check prevents a reused slot from forwarding through a deleted inbound.
func ManagedRelayGate(port int) *RelayGate {
	index := port - RelayBasePort - 1
	if index < 0 || index >= len(relayGates) {
		return nil
	}
	if gate := relayGates[index].Load(); gate != nil {
		return gate
	}
	gate := &RelayGate{changed: make(chan struct{})}
	if relayGates[index].CompareAndSwap(nil, gate) {
		return gate
	}
	return relayGates[index].Load()
}

func (g *RelayGate) wait(ctx context.Context, owner int, email string) error {
	g.mu.Lock()
	if g.waiting >= maxPendingRelayOpens {
		g.mu.Unlock()
		return ErrRelayQueueFull
	}
	g.waiting++
	defer func() {
		g.waiting--
		g.mu.Unlock()
	}()
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		_, admitted := g.accounts[email]
		if g.owner == owner && admitted {
			return nil
		}
		changed := g.changed
		g.mu.Unlock()
		select {
		case <-changed:
		case <-ctx.Done():
		}
		g.mu.Lock()
	}
}

// Set replaces the admitted clients. It waits for nothing: a slow open belongs to a
// connection, and that connection is closed with its client.
func (g *RelayGate) Set(owner int, emails []string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.owner = owner
	g.accounts = make(map[string]struct{}, len(emails))
	for _, email := range emails {
		g.accounts[email] = struct{}{}
	}
	close(g.changed)
	g.changed = make(chan struct{})
}
