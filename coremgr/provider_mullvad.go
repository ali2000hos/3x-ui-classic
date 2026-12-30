package coremgr

import (
	"context"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/mhsanaei/3x-ui/v2/internal/util/wireguard"
	"github.com/xtls/xray-core/common/buf"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol"
	ss "github.com/xtls/xray-core/proxy/shadowsocks"
)

const mullvadPacketSize = 2048 // panel WireGuard MTU <= 1500 plus all supported envelopes

type mullvadSettings struct {
	Version  *uint8 `json:"version,omitempty"`
	Endpoint string `json:"endpoint"`
	Password string `json:"password"`
	Hostname string `json:"hostname"`
	Token    string `json:"token"`
	CA       string `json:"caPEM"`
	target   netip.AddrPort
	tx, rx   []byte
	roots    *x509.CertPool
}

func mullvadTransport(method string, peer map[string]any, options map[string]string, start bool) (func(), error) {
	var cfg mullvadSettings
	invalid := errors.New("invalid or incompatible WireGuard transport settings")
	if raw := strings.TrimSpace(options["extra"]); raw != "" {
		if len(raw) > 16<<10 || raw[0] != '{' || !providerJSON(raw, &cfg) {
			return nil, invalid
		}
	}
	if cfg.Version != nil && (method != "lwo" || (*cfg.Version != 1 && *cfg.Version != 2)) {
		return nil, invalid
	}
	address, _ := peer["address"].(string)
	port, _ := peer["port"].(int)
	target := net.JoinHostPort(address, strconv.Itoa(port))
	if !validPaqetTarget(target) {
		return nil, invalid
	}
	if cfg.Endpoint == "" && method == "lwo" {
		cfg.Endpoint = target
	}
	if !validPaqetTarget(cfg.Endpoint) {
		return nil, errors.New("WireGuard transport requires endpoint host:port")
	}
	if method != "quic" && (cfg.Hostname != "" || cfg.Token != "" || cfg.CA != "") || method != "shadowsocks" && cfg.Password != "" {
		return nil, invalid
	}
	if method == "quic" || method == "shadowsocks" {
		var err error
		cfg.target, err = netip.ParseAddrPort(target)
		if err != nil {
			return nil, errors.New("Mullvad transport requires a WireGuard endpoint IP")
		}
	}
	switch method {
	case "lwo":
		profile, err := providerEndpoint("wireguard", options["profile"], "")
		if err != nil {
			return nil, invalid
		}
		secret, _ := profile["private_key"].(string)
		client, e := wireguard.PublicKeyFromPrivate(secret)
		if e != nil {
			return nil, invalid
		}
		cfg.rx, _ = base64.StdEncoding.DecodeString(client)
		public, _ := peer["public_key"].(string)
		cfg.tx, e = base64.StdEncoding.DecodeString(public)
		if e != nil || len(cfg.tx) != 32 {
			return nil, invalid
		}
	case "udp2tcp", "wg-tcp":
	case "shadowsocks":
		if len(cfg.Password) > 256 {
			return nil, invalid
		}
		if cfg.Password == "" {
			cfg.Password = "mullvad"
		} // public protocol default, tunnel-obfuscation/src/shadowsocks.rs
	case "quic":
		if !dnsName(cfg.Hostname) || cfg.Token == "" || strings.HasPrefix(cfg.Token, "Bearer") || len(cfg.Token) > 4096 || strings.IndexFunc(cfg.Token, func(r rune) bool { return r <= 32 || r >= 127 }) >= 0 {
			return nil, errors.New("Mullvad QUIC requires a TLS hostname and raw authorization token")
		}
		if cfg.CA != "" {
			cfg.roots = x509.NewCertPool()
			if !cfg.roots.AppendCertsFromPEM([]byte(cfg.CA)) {
				return nil, invalid
			}
		}
	default:
		return nil, invalid
	}
	if !start {
		return nil, nil
	}
	local, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		return nil, errors.New("WireGuard loopback listener unavailable")
	}
	peer["address"] = "127.0.0.1"
	peer["port"] = local.LocalAddr().(*net.UDPAddr).Port
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); cfg.serve(ctx, local, method) }()
	return func() { cancel(); local.Close(); <-done }, nil
}

// Pin the first WireGuard initiation to a single loopback sender. The outbound
// socket is private to this process and never routes arbitrary destinations.
func (c *mullvadSettings) serve(ctx context.Context, local *net.UDPConn, method string) {
	var source netip.AddrPort
	var active *mullvadLink
	var readers sync.WaitGroup
	defer func() {
		if active != nil {
			active.close()
		}
		readers.Wait()
	}()
	var retry time.Time
	var packet [mullvadPacketSize + 1]byte
	for {
		n, addr, err := local.ReadFromUDPAddrPort(packet[:])
		if err != nil {
			return
		}
		p := packet[:n]
		if n > mullvadPacketSize || !wgPacket(p) {
			continue
		}
		if !source.IsValid() {
			if p[0] != 1 {
				continue
			}
			source = addr
		}
		if addr != source {
			continue
		}
		if active == nil || active.closed.Load() {
			if time.Now().Before(retry) {
				continue
			}
			retry = time.Now().Add(time.Second)
			active, err = c.open(ctx, method)
			if err != nil {
				continue
			}
			link := active
			readers.Go(func() {
				defer link.closed.Store(true)
				defer link.close()
				var reply [mullvadPacketSize + 1]byte
				for {
					n, err := link.read(reply[:])
					if err != nil {
						return
					}
					if n <= mullvadPacketSize && wgPacket(reply[:n]) {
						local.WriteToUDPAddrPort(reply[:n], source)
					}
				}
			})
		}
		if active.write(p) != nil {
			active.close()
			active = nil
		}
	}
}

type mullvadLink struct {
	closed atomic.Bool
	read   func([]byte) (int, error)
	write  func([]byte) error
	close  func()
}

func (c *mullvadSettings) open(ctx context.Context, method string) (*mullvadLink, error) {
	d := net.Dialer{Timeout: 6 * time.Second}
	if method == "quic" {
		return c.openQUIC(ctx)
	}
	network := "udp"
	if method == "udp2tcp" || method == "wg-tcp" {
		network = "tcp"
	}
	conn, err := d.DialContext(ctx, network, c.Endpoint)
	if err != nil {
		return nil, err
	}
	link := &mullvadLink{close: func() { conn.Close() }}
	send := func(p []byte) error {
		conn.SetWriteDeadline(time.Now().Add(3 * time.Second))
		_, e := conn.Write(p)
		return e
	}
	switch method {
	case "udp2tcp", "wg-tcp":
		// Mullvad udp-over-tcp/src/forward_traffic.rs uses a u16 network-order prefix.
		link.write = func(p []byte) error {
			frame := make([]byte, 2, len(p)+2)
			binary.BigEndian.PutUint16(frame, uint16(len(p)))
			return send(append(frame, p...))
		}
		// ProtonVPN/wireguard-go conn/tcp_tls_utils.go. A normal TunSafe
		// frame uses the same prefix. On receive, a compressed frame carries
		// the next data packet for the previous full receiver index.
		var previous [16]byte
		link.read = func(p []byte) (int, error) {
			var header [2]byte
			if _, err := io.ReadFull(conn, header[:]); err != nil {
				return 0, err
			}
			n := int(binary.BigEndian.Uint16(header[:]))
			offset := 0
			if method == "wg-tcp" && n>>14 == 2 {
				if previous[0] != 4 {
					return 0, errors.New("TunSafe data before full header")
				}
				offset = len(previous)
				n = (n & 0x3fff) + offset
				copy(p, previous[:])
				binary.LittleEndian.PutUint64(p[8:], binary.LittleEndian.Uint64(previous[8:])+1)
			}
			if n > mullvadPacketSize || n < 32 {
				return 0, errors.New("invalid WireGuard TCP frame length")
			}
			if _, err := io.ReadFull(conn, p[offset:n]); err != nil {
				return 0, err
			}
			if method == "wg-tcp" && p[0] == 4 && wgPacket(p[:n]) {
				copy(previous[:], p)
			}
			return n, nil
		}
	case "lwo":
		if c.Version != nil && *c.Version == 2 {
			// LWO v2 uses the relay public key in both directions.
			link.write = func(p []byte) error { return send(lwoV2Encode(p, c.tx)) }
			link.read = func(p []byte) (int, error) {
				n, e := conn.Read(p)
				return lwoV2Decode(p[:n], c.tx), e
			}
			break
		}
		link.write = func(p []byte) error { lwoV1(p, c.tx, false); return send(p) }
		link.read = func(p []byte) (int, error) {
			n, e := conn.Read(p)
			if !lwoV1(p[:n], c.rx, true) {
				return 0, e
			}
			return n, e
		}
	case "shadowsocks":
		account, e := (&ss.Account{CipherType: ss.CipherType_AES_256_GCM, Password: c.Password}).AsAccount()
		if e != nil {
			conn.Close()
			return nil, e
		}
		request := &protocol.RequestHeader{Version: ss.Version, Command: protocol.RequestCommandUDP, Address: xnet.IPAddress(c.target.Addr().AsSlice()), Port: xnet.Port(c.target.Port()), User: &protocol.MemoryUser{Account: account}}
		v := new(ss.Validator)
		if e := v.Add(request.User); e != nil {
			conn.Close()
			return nil, e
		}
		link.write = func(p []byte) error {
			encoded, e := ss.EncodeUDPPacket(request, p)
			if e != nil {
				return e
			}
			defer encoded.Release()
			return send(encoded.Bytes())
		}
		link.read = func(p []byte) (int, error) {
			n, e := conn.Read(p)
			if e != nil || n < 55 {
				return 0, e
			}
			b := buf.New()
			defer b.Release()
			b.Write(p[:n])
			r, msg, e := ss.DecodeUDPPacket(v, b)
			if e != nil || r.Port != request.Port || r.Address.String() != request.Address.String() {
				return 0, nil
			}
			return copy(p, msg.Bytes()), nil
		}
	}
	return link, nil
}

func wgSize(kind byte) int {
	switch kind {
	case 1:
		return 148
	case 2:
		return 92
	case 3:
		return 64
	case 4:
		return 32
	}
	return 0
}
func wgPacket(p []byte) bool {
	if len(p) < 32 || p[1] != 0 || p[2] != 0 || p[3] != 0 {
		return false
	}
	return p[0] == 4 || len(p) == wgSize(p[0])
}

// LWO v1 wire format per Mullvad tunnel-obfuscation/src/lwo/mod.rs.
// Only the fixed region changes. WireGuard authenticates all packet contents.
func lwoV1(p, key []byte, decode bool) bool {
	if len(p) < 2 {
		return false
	}
	kind := p[0]
	if decode {
		if p[1]&0x80 == 0 {
			return false
		}
		kind ^= key[0]
	}
	n := wgSize(kind)
	if n == 0 || len(p) < n {
		return false
	}
	for k := range n {
		p[k] ^= key[k%32]
	}
	if decode {
		p[1] = 0
	} else {
		rand.Read(p[1:2])
		p[1] |= 0x80
	}
	return true
}

// Mullvad android/2026.14, tunnel-obfuscation/src/lwo/v2.rs. The sidecar
// handles packet framing only; WireGuard timers remain owned by sing-box.
func lwoV2Mask(p, key []byte, n int) {
	for k := range n {
		p[k] ^= key[k%32] + byte(len(p)) + byte(k)
	}
}

// The local sender has already passed wgPacket.
func lwoV2Encode(p, key []byte) []byte {
	n := 16
	switch p[0] {
	case 1, 2:
		n = len(p)
		var count [1]byte
		rand.Read(count[:])
		p = append(p, make([]byte, 1+int(count[0]))...)
		rand.Read(p[n:])
	case 3: // cookie replies remain plain
		return p
	}
	lwoV2Mask(p, key, n)
	p[1] = (key[0]+byte(len(p)))&0x3f | 0x40
	return p
}

func lwoV2Decode(p, key []byte) int {
	if len(p) < 32 {
		return 0
	}
	if p[1]&0xc0 != 0x40 {
		if wgPacket(p) {
			return len(p)
		}
		return 0
	}
	mix := key[0] + byte(len(p))
	if p[1] != mix&0x3f|0x40 || p[2] != key[2]+byte(len(p))+2 || p[3] != key[3]+byte(len(p))+3 {
		return 0
	}
	size, n := len(p), 16
	switch kind := p[0] ^ mix; kind {
	case 1, 2:
		size = wgSize(kind)
		if len(p) < size || len(p) > size+256 {
			return 0
		}
		n = size
	case 4:
	default:
		return 0
	}
	lwoV2Mask(p, key, n)
	p[1] = 0
	return size
}
