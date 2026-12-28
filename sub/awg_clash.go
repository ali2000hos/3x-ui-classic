package sub

import (
	"encoding/json"
	"net/netip"

	"github.com/mhsanaei/3x-ui/v2/database/model"
	"github.com/mhsanaei/3x-ui/v2/internal/amneziawg"
)

// Mihomo uses the WireGuard transport plus a separate AWG option block.
// Only include the public configuration of the server, never its private key.
func (s *SubClashService) awgProxies(inbound *model.Inbound, client model.Client, host string) []map[string]any {
	var settings struct {
		Server *amneziawg.ServerSettings `json:"server"`
	}
	if client.PrivateKey == "" || amneziawg.FirstIPv4(client.AllowedIPs) == "" || json.Unmarshal([]byte(inbound.Settings), &settings) != nil || settings.Server == nil || settings.Server.PublicKey == "" {
		return nil
	}
	server := settings.Server
	proxies := s.wireguardPeerProxies(inbound, client, host, wireguardServer{publicKey: server.PublicKey, mtu: amneziawg.EffectiveMTU(server.MTU, server.S4)})
	var dns []string
	bareIPs := true
	for _, addr := range []string{server.PrimaryDNS, server.SecondaryDNS} {
		if addr == "" {
			continue
		}
		dns = append(dns, addr)
		if _, err := netip.ParseAddr(addr); err != nil {
			bareIPs = false
		}
	}
	options := awgClashOptions(server.Obfuscation())
	for _, proxy := range proxies {
		proxy["allowed-ips"] = []string{"0.0.0.0/0"}
		if len(dns) > 0 {
			proxy["dns"] = dns
			// Mihomo attempts to parse these as name servers only with this flag.
			if bareIPs {
				proxy["remote-dns-resolve"] = true
			}
		}
		if len(options) > 0 {
			proxy["amnezia-wg-option"] = options
		}
	}
	return proxies
}

func awgClashOptions(o amneziawg.Obfuscation31) map[string]any {
	options := map[string]any{}
	for key, v := range map[string]int{"jc": o.Jc, "jmin": o.Jmin, "jmax": o.Jmax, "s1": o.S1, "s2": o.S2, "s3": o.S3, "s4": o.S4} {
		if v != 0 {
			options[key] = v
		}
	}
	for key, v := range map[string]string{"h1": o.H1, "h2": o.H2, "h3": o.H3, "h4": o.H4, "i1": o.I1, "i2": o.I2, "i3": o.I3, "i4": o.I4, "i5": o.I5} {
		if v != "" {
			options[key] = v
		}
	}
	for key, v := range map[string]string{
		"header-protection-key":    o.HeaderProtectionKey,
		"content-padding-addition": o.ContentPaddingAddition,
		"rekey-after-time":         o.RekeyAfterTime,
		"rekey-timeout":            o.RekeyTimeout,
		"reject-after-time":        o.RejectAfterTime,
		"keepalive-timeout":        o.KeepaliveTimeout,
		"max-handshake-attempts":   o.MaxHandshakeAttempts,
	} {
		if v != "" {
			options[key] = v
			options["version"] = 3
		}
	}
	for key, v := range map[string]bool{"random-trailers": o.RandomTrailers, "disable-cookies": o.DisableCookies} {
		if v {
			options[key] = true
			options["version"] = 3
		}
	}
	return options
}
