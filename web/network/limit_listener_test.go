package network

import (
	"net"
	"testing"
)

type queueListener struct{ conns chan net.Conn }

func (l queueListener) Accept() (net.Conn, error) {
	c, ok := <-l.conns
	if !ok {
		return nil, net.ErrClosed
	}
	return c, nil
}
func (queueListener) Close() error   { return nil }
func (queueListener) Addr() net.Addr { return &net.TCPAddr{} }

type remoteConn struct {
	net.Conn
	ip     string
	closed bool
}

func (c *remoteConn) RemoteAddr() net.Addr { return &net.TCPAddr{IP: net.ParseIP(c.ip), Port: 40000} }
func (c *remoteConn) Close() error         { c.closed = true; return nil }

func TestLimitListener(t *testing.T) {
	queue := queueListener{conns: make(chan net.Conn, 16)}
	l := NewLimitListener(queue, 3, 2)
	var got []net.Conn
	// every refused connection is followed by one that is let in, which Accept returns
	accept := func(ips ...string) []*remoteConn {
		var all []*remoteConn
		for _, ip := range ips {
			c := &remoteConn{ip: ip}
			all = append(all, c)
			queue.conns <- c
		}
		accepted, err := l.Accept()
		if err != nil {
			t.Fatal(err)
		}
		got = append(got, accepted)
		return all
	}

	accept("203.0.113.1")
	accept("203.0.113.1")
	if all := accept("203.0.113.1", "2001:db8::1"); !all[0].closed || all[1].closed {
		t.Fatal("a source past its share")
	}
	if all := accept("203.0.113.2", "127.0.0.1"); !all[0].closed || all[1].closed {
		t.Fatal("past the total only loopback gets in")
	}
	_ = got[0].Close()
	_ = got[0].Close() // counted once
	if all := accept("203.0.113.3"); all[0].closed {
		t.Fatal("a closed connection did not free its place")
	}
	if all := accept("203.0.113.4", "::1"); !all[0].closed {
		t.Fatal("closing twice freed two places")
	}
}
