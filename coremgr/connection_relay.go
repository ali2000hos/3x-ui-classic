package coremgr

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

// Each accepted stream is pinned to one local SOCKS5 client. Selection never
// interrupts active sessions; stopping or rebinding cancels all of them.
func (c *ConnectionManager) accept(ctx context.Context, l net.Listener) {
	acceptSOCKS(ctx, l, &c.wg, nil, func() string {
		c.m.mu.Lock()
		defer c.m.mu.Unlock()
		return c.targetLocked(c.state.Active)
	})
}

func acceptSOCKS(ctx context.Context, l net.Listener, wg *sync.WaitGroup, traffic *relayTraffic, selectTarget func() string) {
	// one listener carries every user of a connection or VPN profile
	acceptStreams(ctx, l, wg, 4096, func(client net.Conn) {
		if traffic != nil {
			traffic.streams.Add(1)
			defer traffic.streams.Add(-1)
		}
		target := selectTarget()
		if target != "" && ctx.Err() == nil {
			relayWithTraffic(ctx, client, target, 10*time.Second, traffic)
		}
	})
}

func acceptStreams(ctx context.Context, l net.Listener, wg *sync.WaitGroup, limit int, serve func(net.Conn)) {
	slots := make(chan struct{}, limit)
	for {
		client, err := l.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			// A temporary resource shortage must not spin or kill the listener.
			select {
			case <-ctx.Done():
				return
			case <-time.After(time.Second):
				continue
			}
		}
		select {
		case slots <- struct{}{}:
			wg.Go(func() {
				defer func() { <-slots }()
				defer client.Close()
				serve(client)
			})
		default:
			client.Close()
		}
	}
}

func relaySOCKS(ctx context.Context, client net.Conn, target string, timeout time.Duration) {
	relayWithTraffic(ctx, client, target, timeout, nil)
}

type relayTraffic struct {
	streams  atomic.Int64
	up, down atomic.Uint64
	udp      bool
}

func relayWithTraffic(ctx context.Context, client net.Conn, target string, timeout time.Duration, traffic *relayTraffic) {
	stop := context.AfterFunc(ctx, func() { client.Close() })
	defer stop()
	deadline := time.Now().Add(timeout)
	client.SetDeadline(deadline)
	var greeting [2]byte
	if _, err := io.ReadFull(client, greeting[:]); err != nil || greeting[0] != 5 || greeting[1] == 0 {
		return
	}
	methods := make([]byte, greeting[1])
	if _, err := io.ReadFull(client, methods); err != nil {
		return
	}
	if bytes.IndexByte(methods, 0) < 0 {
		client.Write([]byte{5, 255})
		return
	}
	dialer := net.Dialer{Deadline: deadline}
	upstream, err := dialer.DialContext(ctx, "tcp4", target)
	if err != nil {
		return
	}
	defer upstream.Close()
	stopUp := context.AfterFunc(ctx, func() { upstream.Close() })
	defer stopUp()
	upstream.SetDeadline(deadline)
	if _, err = upstream.Write([]byte{5, 1, 0}); err != nil {
		return
	}
	var reply [2]byte
	if _, err = io.ReadFull(upstream, reply[:]); err != nil || reply != [2]byte{5, 0} {
		return
	}
	if _, err = client.Write(reply[:]); err != nil {
		return
	}
	var header [4]byte
	if _, err = io.ReadFull(client, header[:]); err != nil {
		return
	}
	if header[0] == 5 && header[1] == 3 && header[2] == 0 && traffic != nil && traffic.udp {
		relayProviderUDP(client, upstream, header, traffic)
		return
	}
	if header[0] != 5 || header[1] != 1 || header[2] != 0 {
		client.Write([]byte{5, 7, 0, 1, 0, 0, 0, 0, 0, 0})
		return
	}
	if !copySOCKSAddress(upstream, client, header) {
		return
	}
	if _, err = io.ReadFull(upstream, header[:]); err != nil || header[0] != 5 || header[2] != 0 {
		return
	}
	if !copySOCKSAddress(client, upstream, header) || header[1] != 0 {
		return
	}
	// Clear the short handshake deadline only after a complete CONNECT
	// request and response. Subsequent payload is governed by inactivity.
	idle := time.AfterFunc(10*time.Minute, func() { client.Close(); upstream.Close() })
	defer idle.Stop()
	client.SetDeadline(time.Time{})
	upstream.SetDeadline(time.Time{})
	copyStream := func(dst, src net.Conn) {
		// io.Copy prefers ReadFrom on TCPConn. Wrap the destination so that every
		// successful write refreshes the same bidirectional inactivity timer.
		var count *atomic.Uint64
		if traffic != nil {
			count = &traffic.down
			if dst == upstream {
				count = &traffic.up
			}
		}
		if _, err := io.Copy(activityWriter{dst, idle, count}, src); err != nil {
			client.Close()
			upstream.Close()
		} else if tcp, ok := dst.(*net.TCPConn); ok {
			tcp.CloseWrite()
		}
	}
	done := make(chan struct{})
	go func() { copyStream(upstream, client); close(done) }()
	copyStream(client, upstream)
	<-done
}

type activityWriter struct {
	dst   io.Writer
	timer *time.Timer
	count *atomic.Uint64
}

func (w activityWriter) Write(b []byte) (int, error) {
	n, err := w.dst.Write(b)
	if n > 0 {
		if w.count != nil {
			w.count.Add(uint64(n))
		}
		w.timer.Reset(10 * time.Minute)
	}
	return n, err
}

// copySOCKSAddress forwards one bounded SOCKS5 address and port without
// resolving a destination locally or consuming any pipelined application data.
func copySOCKSAddress(dst io.Writer, src io.Reader, header [4]byte) bool {
	var msg [4 + 1 + 255 + 2]byte
	copy(msg[:], header[:])
	n := 4
	var size int
	switch header[3] {
	case 1:
		size = net.IPv4len
	case 4:
		size = net.IPv6len
	case 3:
		if _, err := io.ReadFull(src, msg[n:n+1]); err != nil || msg[n] == 0 {
			return false
		}
		size = int(msg[n])
		n++
	default:
		return false
	}
	end := n + size + 2
	if _, err := io.ReadFull(src, msg[n:end]); err != nil {
		return false
	}
	written, err := dst.Write(msg[:end])
	return err == nil && written == end
}

// Special-use ranges the netip predicates accept, as in TrustTunnel's own check.
var specialPrefixes = func() (list []netip.Prefix) {
	for _, s := range []string{"0.0.0.0/8", "100.64.0.0/10", "192.0.0.0/24", "192.0.2.0/24", "198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24", "240.0.0.0/4",
		"::/96", "64:ff9b:1::/48", "2001::/32", "2001:db8::/32", "2002::/16", "fec0::/10"} {
		list = append(list, netip.MustParsePrefix(s))
	}
	return
}()
var nat64Prefix = netip.MustParsePrefix("64:ff9b::/96")

func publicAddr(ip netip.Addr) bool {
	ip = ip.Unmap().WithZone("")
	if nat64Prefix.Contains(ip) {
		b := ip.As16()
		return publicAddr(netip.AddrFrom4([4]byte(b[12:])))
	}
	return ip.IsGlobalUnicast() && !ip.IsPrivate() && !slices.ContainsFunc(specialPrefixes, func(p netip.Prefix) bool { return p.Contains(ip) })
}

// Tests replace this to reach their own loopback fixtures.
var relayAllowed = publicAddr
var errRelayDenied = errors.New("destination is not a public address")

const relayUser = "core"

// publicRelay is the only way out for a core that cannot check what a DNS name
// resolves to. Names are resolved here and each address is checked when it is used.
func publicRelay() (port int, secret string, stop func(), err error) {
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return 0, "", nil, err
	}
	secret = rand.Text()
	ctx, cancel := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	// All users of one inbound share these slots.
	wg.Go(func() {
		acceptStreams(ctx, l, &wg, 4096, func(c net.Conn) { servePublic(ctx, c, secret) })
	})
	return l.Addr().(*net.TCPAddr).Port, secret, func() { cancel(); l.Close(); wg.Wait() }, nil
}

func servePublic(ctx context.Context, client net.Conn, secret string) {
	stop := context.AfterFunc(ctx, func() { client.Close() })
	defer stop()
	client.SetDeadline(time.Now().Add(10 * time.Second))
	var greeting [2]byte
	if _, err := io.ReadFull(client, greeting[:]); err != nil || greeting[0] != 5 {
		return
	}
	methods := make([]byte, greeting[1])
	if _, err := io.ReadFull(client, methods); err != nil {
		return
	}
	if bytes.IndexByte(methods, 2) < 0 {
		client.Write([]byte{5, 255})
		return
	}
	if _, err := client.Write([]byte{5, 2}); err != nil {
		return
	}
	want := slices.Concat([]byte{1, byte(len(relayUser))}, []byte(relayUser), []byte{byte(len(secret))}, []byte(secret))
	login := make([]byte, len(want))
	if _, err := io.ReadFull(client, login); err != nil {
		return
	}
	if subtle.ConstantTimeCompare(login, want) != 1 {
		client.Write([]byte{1, 1})
		return
	}
	if _, err := client.Write([]byte{1, 0}); err != nil {
		return
	}
	var header [4]byte
	var request bytes.Buffer
	if _, err := io.ReadFull(client, header[:]); err != nil || header[0] != 5 || !copySOCKSAddress(&request, client, header) {
		return
	}
	client.SetDeadline(time.Time{})
	reply := []byte{5, 7, 0, 1, 0, 0, 0, 0, 0, 0}
	switch header[1] {
	case 1:
		host, port := socksHost(request.Bytes())
		dialer := net.Dialer{Timeout: 30 * time.Second, Control: func(_, address string, _ syscall.RawConn) error {
			if to, err := netip.ParseAddrPort(address); err != nil || !relayAllowed(to.Addr()) {
				return errRelayDenied
			}
			return nil
		}}
		target, err := dialer.DialContext(ctx, "tcp", net.JoinHostPort(host, strconv.Itoa(int(port))))
		if err != nil {
			reply[1] = 4
			for code, cause := range map[byte]error{2: errRelayDenied, 3: syscall.ENETUNREACH, 5: syscall.ECONNREFUSED} {
				if errors.Is(err, cause) {
					reply[1] = code
				}
			}
			client.Write(reply)
			return
		}
		defer target.Close()
		reply[1] = 0
		if _, err = client.Write(reply); err != nil {
			return
		}
		done := make(chan struct{})
		// No idle limit: the core ends a stream by closing its side.
		go func() { io.Copy(target, client); target.Close(); close(done) }()
		if _, err = io.Copy(client, target); err != nil {
			client.Close()
		} else {
			client.(*net.TCPConn).CloseWrite()
		}
		<-done
	case 3:
		servePublicUDP(ctx, client, reply)
	default:
		client.Write(reply)
	}
}

// Requests and datagrams share this layout: three bytes, address type, address, port.
func socksHost(b []byte) (string, uint16) {
	end := len(b) - 2
	port := binary.BigEndian.Uint16(b[end:])
	if b[3] == 3 {
		return string(b[5:end]), port
	}
	ip, _ := netip.AddrFromSlice(b[4:end])
	return ip.String(), port
}

// shortcut: larger datagrams are dropped to bound memory per association, raise it if a real protocol needs more.
const relayDatagram = 16 << 10
const socksHeaderMax = 4 + 1 + 255 + 2

func servePublicUDP(ctx context.Context, client net.Conn, reply []byte) {
	reply[1] = 1
	inside, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		client.Write(reply)
		return
	}
	defer inside.Close()
	outside, err := net.ListenUDP("udp", nil)
	if err != nil {
		client.Write(reply)
		return
	}
	defer outside.Close()
	own := inside.LocalAddr().(*net.UDPAddr).AddrPort()
	reply[1] = 0
	copy(reply[4:], own.Addr().AsSlice())
	binary.BigEndian.PutUint16(reply[8:], own.Port())
	if _, err = client.Write(reply); err != nil {
		return
	}
	var wg sync.WaitGroup
	defer wg.Wait()
	closeAll := func() { client.Close(); inside.Close(); outside.Close() }
	defer closeAll()
	wg.Go(func() { client.Read(make([]byte, 1)); closeAll() })

	var mu sync.Mutex
	var peer netip.AddrPort
	resolved := map[string]netip.AddrPort{}
	headers := map[netip.AddrPort][]byte{} // answers carry the address the client asked for
	wg.Go(func() {
		defer closeAll()
		buf := make([]byte, socksHeaderMax+relayDatagram+1)
		for {
			n, from, err := inside.ReadFromUDPAddrPort(buf)
			if err != nil {
				return
			}
			size := socksDatagramPayload(buf[:n])
			if size < 0 || size > relayDatagram || peer.IsValid() && from != peer {
				continue
			}
			header := buf[:n-size]
			to, known := resolved[string(header)]
			if !known {
				if to = resolvePublic(ctx, header); !to.IsValid() {
					continue
				}
			}
			mu.Lock()
			peer = from
			if !known {
				if len(resolved) >= 1024 {
					clear(resolved)
					clear(headers)
				}
				resolved[string(header)] = to
				headers[to] = bytes.Clone(header)
			}
			mu.Unlock()
			outside.WriteToUDPAddrPort(buf[n-size:n], to)
		}
	})
	buf := make([]byte, socksHeaderMax+relayDatagram+1)
	for {
		n, from, err := outside.ReadFromUDPAddrPort(buf[socksHeaderMax:])
		if err != nil {
			return
		}
		if n > relayDatagram {
			continue
		}
		from = netip.AddrPortFrom(from.Addr().Unmap(), from.Port())
		mu.Lock()
		to, header := peer, headers[from]
		mu.Unlock()
		if !to.IsValid() {
			continue
		}
		if header == nil {
			kind := byte(1)
			if from.Addr().Is6() {
				kind = 4
			}
			header = binary.BigEndian.AppendUint16(append([]byte{0, 0, 0, kind}, from.Addr().AsSlice()...), from.Port())
		}
		start := socksHeaderMax - len(header)
		copy(buf[start:], header)
		if _, err = inside.WriteToUDPAddrPort(buf[start:socksHeaderMax+n], to); err != nil {
			return
		}
	}
}

func resolvePublic(ctx context.Context, header []byte) netip.AddrPort {
	host, port := socksHost(header)
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	ips, _ := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
	for _, ip := range ips {
		if relayAllowed(ip) {
			return netip.AddrPortFrom(ip.Unmap().WithZone(""), port)
		}
	}
	return netip.AddrPort{}
}
