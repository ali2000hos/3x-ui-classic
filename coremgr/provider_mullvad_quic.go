package coremgr

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"net/http"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
)

// The token is sent only to a TLS-verified name. Never follow a redirect or
// disable certificate checks, even for a public relay-list token.
func (c *mullvadSettings) openQUIC(ctx context.Context) (*mullvadLink, error) {
	setup, cancel := context.WithTimeout(ctx, 6*time.Second)
	defer cancel()
	conn, err := quic.DialAddr(setup, c.Endpoint, &tls.Config{ServerName: c.Hostname, RootCAs: c.roots, NextProtos: []string{http3.NextProtoH3}, MinVersion: tls.VersionTLS13}, &quic.Config{EnableDatagrams: true, MaxIdleTimeout: 60 * time.Second, KeepAlivePeriod: 20 * time.Second})
	if err != nil {
		return nil, err
	}
	closeConn := func() { conn.CloseWithError(0, "") }
	stop := context.AfterFunc(ctx, closeConn)
	defer stop()
	fail := func() (*mullvadLink, error) { closeConn(); return nil, errors.New("Mullvad CONNECT-UDP unavailable") }
	tr := http3.Transport{EnableDatagrams: true, MaxResponseHeaderBytes: 8192}
	client := tr.NewClientConn(conn)
	select {
	case <-client.ReceivedSettings():
		s := client.Settings()
		if s == nil || !s.EnableDatagrams || !s.EnableExtendedConnect {
			return fail()
		}
	case <-setup.Done():
		return fail()
	case <-client.Context().Done():
		return fail()
	}
	stream, err := client.OpenRequestStream(setup)
	if err != nil {
		return fail()
	}
	deadline, _ := setup.Deadline()
	stream.SetDeadline(deadline)
	uri := fmt.Sprintf("https://%s/.well-known/masque/udp/%s/%d/", c.Hostname, c.target.Addr(), c.target.Port())
	req, err := http.NewRequestWithContext(ctx, http.MethodConnect, uri, nil)
	if err != nil {
		return fail()
	}
	req.Proto = "connect-udp"
	req.Header.Set("Authorization", "Bearer "+c.Token)
	req.Header.Set("Capsule-Protocol", "?1")
	req.Header.Set("X-Mullvad-Uplink-Mtu", "1280")
	if stream.SendRequestHeader(req) != nil {
		return fail()
	}
	response, err := stream.ReadResponse()
	if err != nil || response.StatusCode != http.StatusOK {
		return fail()
	}
	stream.SetDeadline(time.Time{})
	var sequence uint16
	var fragments [32]mullvadFragments
	link := &mullvadLink{close: closeConn}
	link.write = func(p []byte) error {
		const chunk = 1100 // fits the minimum 1200-byte QUIC datagram
		if len(p) <= chunk {
			return stream.SendDatagram(append([]byte{0}, p...))
		}
		sequence++
		for n := 0; n < 2; n++ {
			start := n * chunk
			end := min(len(p), start+chunk)
			header := []byte{1, byte(sequence >> 8), byte(sequence), byte(n + 1), 2}
			if e := stream.SendDatagram(append(header, p[start:end]...)); e != nil {
				return e
			}
		}
		return nil
	}
	link.read = func(p []byte) (int, error) {
		data, e := stream.ReceiveDatagram(ctx)
		if e != nil || len(data) < 2 || len(data) > len(p) {
			return 0, e
		}
		if data[0] == 0 {
			return copy(p, data[1:]), nil
		}
		// Mullvad masque-proxy/src/fragment.rs: context 1, big-endian
		// packet ID, 1-based index, count. With our MTU at most two parts fit.
		if data[0] != 1 || len(data) <= 5 || data[4] != 2 || data[3] < 1 || data[3] > 2 {
			return 0, nil
		}
		id := binary.BigEndian.Uint16(data[1:])
		slot := &fragments[id%uint16(len(fragments))]
		if slot.id != id || time.Since(slot.when) > 5*time.Second {
			*slot = mullvadFragments{id: id, when: time.Now()}
		}
		slot.parts[data[3]-1] = data[5:]
		a, b := slot.parts[0], slot.parts[1]
		if a == nil || b == nil {
			return 0, nil
		}
		*slot = mullvadFragments{}
		if len(a)+len(b) > mullvadPacketSize {
			return 0, nil
		}
		return copy(p, a) + copy(p[len(a):], b), nil
	}
	return link, nil
}

type mullvadFragments struct {
	id    uint16
	when  time.Time
	parts [2][]byte
}
