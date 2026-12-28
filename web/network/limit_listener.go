package network

import (
	"net"
	"net/netip"
	"sync"
)

type limitListener struct {
	net.Listener
	total, perSource int

	mu       sync.Mutex
	open     int
	bySource map[netip.Prefix]int
}

// NewLimitListener closes an accepted connection at once when the total or its source
// (an IPv4 address or IPv6 /64) is at its limit, rather than leaving it in the backlog.
// Loopback is never refused: a local proxy and an SSH tunnel always get in.
func NewLimitListener(l net.Listener, total, perSource int) net.Listener {
	return &limitListener{Listener: l, total: total, perSource: perSource, bySource: map[netip.Prefix]int{}}
}

func (l *limitListener) Accept() (net.Conn, error) {
	for {
		c, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		source, counted := connSource(c.RemoteAddr())
		if !counted {
			return c, nil
		}
		if !l.acquire(source) {
			_ = c.Close()
			continue
		}
		return &limitConn{Conn: c, release: func() { l.release(source) }}, nil
	}
}

func (l *limitListener) acquire(source netip.Prefix) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.open >= l.total || l.bySource[source] >= l.perSource {
		return false
	}
	l.open++
	l.bySource[source]++
	return true
}

func (l *limitListener) release(source netip.Prefix) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.open--
	if l.bySource[source]--; l.bySource[source] <= 0 {
		delete(l.bySource, source)
	}
}

// connSource is the per-source bucket of addr; loopback and unparseable sources have none.
func connSource(addr net.Addr) (netip.Prefix, bool) {
	ap, err := netip.ParseAddrPort(addr.String())
	if err != nil {
		return netip.Prefix{}, false
	}
	ip := ap.Addr().Unmap()
	if ip.IsLoopback() {
		return netip.Prefix{}, false
	}
	bits := 32
	if ip.Is6() {
		bits = 64
	}
	prefix, err := ip.Prefix(bits)
	return prefix, err == nil
}

type limitConn struct {
	net.Conn
	once    sync.Once
	release func()
}

func (c *limitConn) Close() error {
	err := c.Conn.Close()
	c.once.Do(c.release)
	return err
}
