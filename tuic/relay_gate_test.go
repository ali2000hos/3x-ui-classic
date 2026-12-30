package tuic

import (
	"context"
	"errors"
	"net"
	"testing"
	"time"
)

func testRelayGate() *RelayGate {
	return &RelayGate{changed: make(chan struct{})}
}

func waitRelayWaiters(t *testing.T, gate *RelayGate, want int) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for {
		gate.mu.Lock()
		got := gate.waiting
		gate.mu.Unlock()
		if got == want {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("pending relay opens = %d, want %d", got, want)
		}
		time.Sleep(time.Millisecond)
	}
}

func TestRelayWaitQueueRejectsOverflowAndCancelsEveryWaiter(t *testing.T) {
	gate := testRelayGate()
	relay := &Relay{Gate: gate, InboundID: 17, Addr: "127.0.0.1:1"}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, maxPendingRelayOpens)
	target := &Address{Type: AddrTypeIPv4, IP: net.IPv4(127, 0, 0, 1), Port: 9}
	for range maxPendingRelayOpens {
		go func() {
			conn, err := relay.DialTCP(ctx, "waiting@test", target)
			if conn != nil {
				_ = conn.Close()
			}
			done <- err
		}()
	}
	waitRelayWaiters(t, gate, maxPendingRelayOpens)
	if _, err := relay.DialTCP(ctx, "overflow@test", target); !errors.Is(err, ErrRelayQueueFull) {
		t.Fatalf("overflow error = %v, want %v", err, ErrRelayQueueFull)
	}
	cancel()
	for range maxPendingRelayOpens {
		select {
		case err := <-done:
			if !errors.Is(err, context.Canceled) {
				t.Fatalf("canceled pending open returned %v", err)
			}
		case <-time.After(time.Second):
			t.Fatal("canceled relay open remained blocked")
		}
	}
	waitRelayWaiters(t, gate, 0)
}

func TestRelayGateUpdateDoesNotWaitForAStalledOpen(t *testing.T) {
	gate := testRelayGate()
	gate.Set(17, []string{"stalled@test", "revoked@test"})
	stalled, stop := context.WithCancel(context.Background())
	relay := &Relay{Gate: gate, InboundID: 17, Addr: "192.0.2.1:9"}
	target := &Address{Type: AddrTypeIPv4, IP: net.IPv4(127, 0, 0, 1), Port: 9}
	opened := make(chan struct{})
	go func() {
		defer close(opened)
		if conn, err := relay.DialTCP(stalled, "stalled@test", target); err == nil {
			_ = conn.Close()
		}
	}()
	defer func() { stop(); <-opened }()
	time.Sleep(20 * time.Millisecond)

	updated := make(chan struct{})
	go func() {
		gate.Set(17, []string{"stalled@test", "new@test"})
		close(updated)
	}()
	select {
	case <-updated:
	case <-time.After(500 * time.Millisecond):
		t.Fatal("the update waited for a stalled open")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	if err := gate.wait(ctx, 17, "new@test"); err != nil {
		t.Fatal("a new client was not admitted:", err)
	}
	for _, refused := range []struct {
		owner int
		email string
	}{{17, "revoked@test"}, {18, "new@test"}} {
		if err := gate.wait(ctx, refused.owner, refused.email); !errors.Is(err, context.DeadlineExceeded) {
			t.Errorf("inbound %d admitted %s: %v", refused.owner, refused.email, err)
		}
	}
}

func TestServerCloseCancelsQueuedUDPAssociation(t *testing.T) {
	gate := testRelayGate()
	server, client, id, _ := startLifecycleTestServerWithRelay(t, &Relay{
		Gate: gate, InboundID: 99101, Addr: "127.0.0.1:1",
	}, "closing@test")
	_, _ = authenticatedServerConnection(t, server, id)
	audit3SendPacket(t, client, packetTransportDatagram, 99, 1, "queued")
	waitRelayWaiters(t, gate, 1)
	closed := make(chan error, 1)
	go func() { closed <- server.Close() }()
	select {
	case err := <-closed:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		t.Fatal("server shutdown waited for relay update timeout")
	}
	waitRelayWaiters(t, gate, 0)
	if bytes := server.pendingUdpBudget.bytes.Load(); bytes != 0 {
		t.Fatalf("shutdown retained %d bytes of queued UDP packets", bytes)
	}
}
