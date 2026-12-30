package coremgr

import (
	"encoding/binary"
	"io"
	"net"
	"net/netip"
	"sync"
	"time"
)

// The two TCP control connections own one SOCKS association. Bind a fresh
// loopback socket for each pair, never resolve the datagram's destination
// here, and never allow the proxy's reply to redirect outside loopback.
func relayProviderUDP(client, upstream net.Conn, header [4]byte, traffic *relayTraffic) {
	if !copySOCKSAddress(io.Discard, client, header) {
		return
	}
	var reply = [10]byte{5, 3, 0, 1}
	if _, err := upstream.Write(reply[:]); err != nil {
		return
	}
	if _, err := io.ReadFull(upstream, reply[:]); err != nil || reply[0] != 5 || reply[1] != 0 || reply[2] != 0 || reply[3] != 1 {
		return
	}
	loopback := netip.MustParseAddr("127.0.0.1")
	host := netip.AddrFrom4([4]byte(reply[4:8]))
	port := binary.BigEndian.Uint16(reply[8:])
	if host != loopback && !host.IsUnspecified() || port == 0 {
		return
	}
	target := netip.AddrPortFrom(loopback, port)
	sock, err := net.ListenUDP("udp4", net.UDPAddrFromAddrPort(netip.AddrPortFrom(loopback, 0)))
	if err != nil {
		return
	}
	defer sock.Close()
	own := sock.LocalAddr().(*net.UDPAddr).AddrPort()
	if own == target {
		return
	}
	copy(reply[4:8], net.IPv4(127, 0, 0, 1).To4())
	binary.BigEndian.PutUint16(reply[8:], own.Port())
	if _, err = client.Write(reply[:]); err != nil {
		return
	}
	var wg sync.WaitGroup
	for _, conn := range []net.Conn{client, upstream} {
		conn.SetDeadline(time.Time{})
		wg.Go(func() { var b [1]byte; conn.Read(b[:]); sock.Close() })
	}
	defer func() { client.Close(); upstream.Close(); wg.Wait() }()
	var peer netip.AddrPort
	buf := make([]byte, 65535)
	sock.SetReadDeadline(time.Now().Add(10 * time.Second))
	for {
		n, addr, err := sock.ReadFromUDPAddrPort(buf)
		if err != nil {
			return
		}
		payload := socksDatagramPayload(buf[:n])
		if addr.Addr() != loopback || payload < 0 {
			continue
		}
		dst, count := target, &traffic.up
		if addr == target {
			if !peer.IsValid() {
				continue
			}
			dst, count = peer, &traffic.down
		} else if !peer.IsValid() {
			peer = addr
		} else if addr != peer {
			continue
		}
		if _, err = sock.WriteToUDPAddrPort(buf[:n], dst); err != nil {
			return
		}
		count.Add(uint64(payload))
		sock.SetReadDeadline(time.Now().Add(2 * time.Minute))
	}
}

// RFC 1928, section 7. Drop fragmented or truncated packets.
func socksDatagramPayload(b []byte) int {
	if len(b) < 5 || b[0] != 0 || b[1] != 0 || b[2] != 0 {
		return -1
	}
	switch b[3] {
	case 1:
		return len(b) - 10
	case 4:
		return len(b) - 22
	case 3:
		if b[4] != 0 {
			return len(b) - 7 - int(b[4])
		}
	}
	return -1
}
