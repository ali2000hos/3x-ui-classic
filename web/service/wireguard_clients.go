package service

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/netip"
	"strings"

	"github.com/google/uuid"
	"github.com/xtls/xray-core/infra/conf"
	"golang.org/x/crypto/curve25519"

	"github.com/mhsanaei/3x-ui/v2/database/model"
	"github.com/mhsanaei/3x-ui/v2/util/common"
)

// A WireGuard inbound keeps two lists: "peers", the hand-made entries the core reads as
// they are, and "clients", full panel users that become peers only in the generated config.

var wireguardClientKeys = []string{"privateKey", "publicKey", "preSharedKey", "allowedIPs", "keepAlive", "clientAllowedIPs"}

// withWireguardPeers appends the clients in service to the stored peers. The email is
// what makes the core count each client's traffic.
func withWireguardPeers(settings map[string]any, clients []any) {
	peers, _ := settings["peers"].([]any)
	if peers == nil {
		peers = []any{}
	}
	for _, entry := range clients {
		client, _ := entry.(map[string]any)
		publicKey, _ := client["publicKey"].(string)
		allowed, _ := client["allowedIPs"].([]any)
		if publicKey == "" || len(allowed) == 0 { // without them the client would take everyone's traffic
			continue
		}
		peer := map[string]any{"publicKey": publicKey, "allowedIPs": allowed, "email": client["email"]}
		if psk, _ := client["preSharedKey"].(string); psk != "" {
			peer["preSharedKey"] = psk
		}
		if keepAlive, _ := client["keepAlive"].(float64); keepAlive > 0 {
			peer["keepAlive"] = keepAlive
		}
		peers = append(peers, peer)
	}
	settings["peers"] = peers
	delete(settings, "clients")
}

// withWireguardAccount adds what XrayAPI.AddUser needs for a WireGuard client.
func withWireguardAccount(user map[string]any, client model.Client) map[string]any {
	user["publicKey"], user["preSharedKey"] = client.PublicKey, client.PreSharedKey
	user["allowedIPs"], user["keepAlive"] = client.AllowedIPs, client.KeepAlive
	user["exits"] = client.Exits
	return user
}

// prepareWireguard completes the clients of a WireGuard inbound about to be saved. A
// client keeps the stored keys and address the request leaves out.
func prepareWireguard(oldSettings, newSettings string) (string, error) {
	var parsed, old map[string]any
	if json.Unmarshal([]byte(newSettings), &parsed) != nil {
		return newSettings, nil
	}
	if clients, _ := parsed["clients"].([]any); len(clients) == 0 {
		return newSettings, nil
	}
	_ = json.Unmarshal([]byte(oldSettings), &old)
	stored := map[string]map[string]any{}
	oldClients, _ := old["clients"].([]any)
	for _, entry := range oldClients {
		if client, ok := entry.(map[string]any); ok {
			if email, ok := client["email"].(string); ok {
				stored[email] = client
			}
		}
	}
	for _, entry := range parsed["clients"].([]any) {
		if client, ok := entry.(map[string]any); ok {
			if email, ok := client["email"].(string); ok {
				keepWireguardKeys(stored[email], client)
			}
		}
	}
	if err := fillWireguardClients(parsed); err != nil {
		return "", err
	}
	out, err := json.MarshalIndent(parsed, "", "  ")
	return string(out), err
}

// keepWireguardKeys copies into updated what it does not mention.
func keepWireguardKeys(old, updated map[string]any) {
	// a new private key without its public key gets the public key derived again
	if private, sent := updated["privateKey"]; sent && private != old["privateKey"] {
		if _, sent := updated["publicKey"]; !sent {
			old = map[string]any{"preSharedKey": old["preSharedKey"], "allowedIPs": old["allowedIPs"],
				"keepAlive": old["keepAlive"], "clientAllowedIPs": old["clientAllowedIPs"]}
		}
	}
	for _, key := range wireguardClientKeys {
		if _, sent := updated[key]; !sent && old[key] != nil {
			updated[key] = old[key]
		}
	}
}

// fillWireguardClients generates missing keys and tunnel addresses, and refuses what the
// core cannot read (it would not start) or what would give one client another's traffic.
func fillWireguardClients(settings map[string]any) error {
	keys := map[string]bool{} // public keys in hex, the form that does not depend on the spelling
	used := newAddressPool()
	if server, ok := settings["server"].(map[string]any); ok {
		ip, _ := server["subnetIp"].(string)
		cidr, _ := server["subnetCidr"].(float64)
		if addr, err := netip.ParseAddr(ip); err == nil && addr.Is4() && cidr > 0 && cidr <= 30 {
			used.base = netip.PrefixFrom(addr, int(cidr)).Masked()
		}
	}
	peers, _ := settings["peers"].([]any)
	for _, entry := range peers {
		peer, _ := entry.(map[string]any)
		publicKey, _ := peer["publicKey"].(string)
		if parsed, err := conf.ParseWireGuardKey(publicKey); err == nil {
			keys[parsed] = true
		}
		for _, value := range stringList(peer["allowedIPs"]) {
			if prefix, ok := parseAllowedIP(value); ok && prefix.Bits() > 0 {
				used.take(prefix)
			}
		}
	}

	clients, _ := settings["clients"].([]any)
	var withoutAddress []map[string]any
	for _, entry := range clients {
		client, ok := entry.(map[string]any)
		if !ok {
			return common.NewError("wireguard: unreadable client")
		}
		email, _ := client["email"].(string)
		if email == "" {
			return common.NewError("wireguard: every client needs an email")
		}
		if id, _ := client["id"].(string); id == "" {
			client["id"] = uuid.NewString()
		}
		publicKey, err := wireguardKeys(client)
		if err != nil {
			return common.NewErrorf("wireguard client %s: %v", email, err)
		}
		if keys[publicKey] {
			return common.NewError("wireguard: the public key is used twice:", email)
		}
		keys[publicKey] = true
		if keepAlive, ok := client["keepAlive"].(float64); !ok || keepAlive <= 0 || keepAlive > 65535 {
			delete(client, "keepAlive")
		} else {
			client["keepAlive"] = int(keepAlive)
		}

		var allowed []any
		for _, value := range stringList(client["allowedIPs"]) {
			if value = strings.TrimSpace(value); value == "" {
				continue
			}
			prefix, ok := parseAllowedIP(value)
			if !ok || prefix.Bits() == 0 {
				return common.NewErrorf("wireguard client %s: invalid address %s", email, value)
			}
			if used.overlaps(prefix) {
				return common.NewErrorf("wireguard client %s: the address %s is already in use", email, prefix)
			}
			used.take(prefix)
			allowed = append(allowed, prefix.String())
		}
		if len(allowed) == 0 {
			withoutAddress = append(withoutAddress, client)
			continue
		}
		client["allowedIPs"] = allowed
	}
	// after every typed address is known, so none is handed out twice
	for _, client := range withoutAddress {
		address, err := used.next()
		if err != nil {
			return err
		}
		client["allowedIPs"] = []any{address.String()}
	}
	return nil
}

// wireguardKeys generates or derives what is missing and returns the public key in hex.
func wireguardKeys(client map[string]any) (string, error) {
	private, _ := client["privateKey"].(string)
	public, _ := client["publicKey"].(string)
	if private != "" || public == "" {
		var secret []byte
		if private == "" {
			secret = make([]byte, curve25519.ScalarSize)
			if _, err := rand.Read(secret); err != nil {
				return "", err
			}
			secret[0] &= 248
			secret[31] = (secret[31] & 127) | 64
			client["privateKey"] = base64.StdEncoding.EncodeToString(secret)
		} else {
			var err error
			if secret, err = wireguardKeyBytes(private); err != nil {
				return "", err
			}
		}
		derived, err := curve25519.X25519(secret, curve25519.Basepoint)
		if err != nil {
			return "", err
		}
		if public != "" {
			raw, err := wireguardKeyBytes(public)
			if err != nil {
				return "", err
			}
			if !bytes.Equal(raw, derived) {
				return "", common.NewError("the private and public keys do not match")
			}
		}
		public = base64.StdEncoding.EncodeToString(derived)
		client["publicKey"] = public
	}
	if psk, _ := client["preSharedKey"].(string); psk != "" {
		if _, err := wireguardKeyBytes(psk); err != nil {
			return "", err
		}
	}
	raw, err := wireguardKeyBytes(public)
	return hex.EncodeToString(raw), err
}

// wireguardKeyBytes reads a key in any spelling the core takes.
func wireguardKeyBytes(key string) ([]byte, error) {
	parsed, err := conf.ParseWireGuardKey(key)
	if err != nil {
		return nil, err
	}
	raw, err := hex.DecodeString(parsed)
	if err != nil || len(raw) != curve25519.ScalarSize {
		return nil, common.NewError("a key needs 32 bytes")
	}
	return raw, nil
}

func stringList(value any) (list []string) {
	items, _ := value.([]any)
	for _, item := range items {
		if text, ok := item.(string); ok {
			list = append(list, text)
		}
	}
	return list
}

// parseAllowedIP reads an address or a range, a bare address as a single host.
func parseAllowedIP(value string) (netip.Prefix, bool) {
	if prefix, err := netip.ParsePrefix(value); err == nil {
		return prefix, true
	}
	address, err := netip.ParseAddr(value)
	if err != nil || address.Zone() != "" {
		return netip.Prefix{}, false
	}
	return netip.PrefixFrom(address, address.BitLen()), true
}

// addressPool holds the tunnel addresses taken: single hosts apart from the few ranges,
// so thousands of clients stay quick.
type addressPool struct {
	hosts  map[netip.Addr]bool
	ranges []netip.Prefix
	base   netip.Prefix // the /24 of the first IPv4 address in use
}

func newAddressPool() *addressPool {
	return &addressPool{hosts: map[netip.Addr]bool{}}
}

func (p *addressPool) take(prefix netip.Prefix) {
	if !p.base.IsValid() && prefix.Addr().Is4() {
		p.base, _ = prefix.Addr().Prefix(24)
	}
	if prefix.IsSingleIP() {
		p.hosts[prefix.Addr()] = true
	} else {
		p.ranges = append(p.ranges, prefix.Masked())
	}
}

func (p *addressPool) overlaps(prefix netip.Prefix) bool {
	for _, other := range p.ranges {
		if other.Overlaps(prefix) {
			return true
		}
	}
	if prefix.IsSingleIP() {
		return p.hosts[prefix.Addr()]
	}
	for host := range p.hosts {
		if prefix.Contains(host) {
			return true
		}
	}
	return false
}

// next takes the first free address of the /24 in use (10.0.0.0/24 on a new inbound), then
// of the /16 around it. The first two belong to the network and the server.
func (p *addressPool) next() (netip.Prefix, error) {
	base := p.base
	if !base.IsValid() {
		base = netip.MustParsePrefix("10.0.0.0/24")
	}
	wide, _ := base.Addr().Prefix(16)
	for _, scope := range []netip.Prefix{base, wide} {
		for address := scope.Addr().Next().Next(); scope.Contains(address); address = address.Next() {
			last := address.As4()[3]
			if prefix := netip.PrefixFrom(address, 32); last != 0 && last != 255 && !p.overlaps(prefix) {
				p.take(prefix)
				return prefix, nil
			}
		}
	}
	return netip.Prefix{}, common.NewError("wireguard: no free address left in", wide)
}
