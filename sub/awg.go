package sub

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"github.com/mhsanaei/3x-ui/v2/database/model"
	"github.com/mhsanaei/3x-ui/v2/internal/amneziawg"
	"net"
	"strconv"
	"strings"
)

func amneziaWGHeaderOrDefault(value, fallback string) string {
	if strings.TrimSpace(value) == "" {
		return fallback
	}
	return value
}

// amneziaWGConfigText is the plain client profile wrapped in the vpn:// link.
func amneziaWGConfigText(server *amneziawg.ServerSettings, client *model.Client, host string, port int, remark string) string {
	return wireConfigText(server, client, host, port, remark, true)
}

func wireConfigText(server *amneziawg.ServerSettings, client *model.Client, host string, port int, remark string, awg bool) string {
	lines := []string{
		"[Interface]",
		"PrivateKey = " + client.PrivateKey,
		"Address = " + strings.Join(client.AllowedIPs, ", "),
	}

	var dns []string
	if server.PrimaryDNS != "" {
		dns = append(dns, server.PrimaryDNS)
	}
	if server.SecondaryDNS != "" {
		dns = append(dns, server.SecondaryDNS)
	}
	if len(dns) > 0 {
		lines = append(lines, "DNS = "+strings.Join(dns, ", "))
	}
	if awg {
		// Always emitted: a missing MTU line leaves the client on its own 1420
		// default and fragments the client-to-server direction once S4 passes 20.
		lines = append(lines, fmt.Sprintf("MTU = %d", amneziawg.EffectiveMTU(server.MTU, server.S4)))

		lines = append(lines,
			fmt.Sprintf("Jc = %d", server.Jc),
			fmt.Sprintf("Jmin = %d", server.Jmin),
			fmt.Sprintf("Jmax = %d", server.Jmax),
			fmt.Sprintf("S1 = %d", server.S1),
			fmt.Sprintf("S2 = %d", server.S2),
		)
		if server.S3 > 0 {
			lines = append(lines, fmt.Sprintf("S3 = %d", server.S3))
		}
		if server.S4 > 0 {
			lines = append(lines, fmt.Sprintf("S4 = %d", server.S4))
		}
		lines = append(lines,
			"H1 = "+amneziaWGHeaderOrDefault(server.H1, "1"),
			"H2 = "+amneziaWGHeaderOrDefault(server.H2, "2"),
			"H3 = "+amneziaWGHeaderOrDefault(server.H3, "3"),
			"H4 = "+amneziaWGHeaderOrDefault(server.H4, "4"),
		)
		for i, v := range []string{server.I1, server.I2, server.I3, server.I4, server.I5} {
			if v != "" {
				lines = append(lines, fmt.Sprintf("I%d = %s", i+1, v))
			}
		}
		optional := []struct{ key, v string }{
			{"HeaderProtectionKey", server.HeaderProtectionKey},
			{"ContentPaddingAddition", server.ContentPaddingAddition},
			{"RekeyAfterTime", server.RekeyAfterTime},
			{"RekeyTimeout", server.RekeyTimeout},
			{"RejectAfterTime", server.RejectAfterTime},
			{"KeepaliveTimeout", server.KeepaliveTimeout},
			{"MaxHandshakeAttempts", server.MaxHandshakeAttempts},
		}
		for _, p := range optional {
			if p.v != "" {
				lines = append(lines, p.key+" = "+p.v)
			}
		}
		if server.RandomTrailers {
			lines = append(lines, "RandomTrailers = on")
		}
		if server.DisableCookies {
			lines = append(lines, "DisableCookies = on")
		}

	} else if server.MTU > 0 {
		lines = append(lines, fmt.Sprintf("MTU = %d", server.MTU))
	}
	lines = append(lines, "", "# "+remark, "[Peer]", "PublicKey = "+server.PublicKey)
	if client.PreSharedKey != "" {
		lines = append(lines, "PresharedKey = "+client.PreSharedKey)
	}
	if amneziawg.ValidateConfigValue("client routes", client.ClientAllowedIPs) != nil || amneziawg.ValidateConfigValue("server routes", server.ClientAllowedIPs) != nil {
		return ""
	}
	allowedIPs := strings.TrimSpace(client.ClientAllowedIPs)
	if allowedIPs == "" {
		allowedIPs = strings.TrimSpace(server.ClientAllowedIPs)
	}
	if allowedIPs == "" {
		allowedIPs = "0.0.0.0/0"
	}
	endpoint := net.JoinHostPort(strings.Trim(host, "[]"), strconv.Itoa(port))
	lines = append(lines, "AllowedIPs = "+allowedIPs, "Endpoint = "+endpoint)
	if client.KeepAlive > 0 {
		lines = append(lines, fmt.Sprintf("PersistentKeepalive = %d", client.KeepAlive))
	}
	// A control character would split its line, and the split can re-open
	// [Interface], whose PostUp runs as root wherever awg-quick applies this.
	for _, line := range lines {
		if amneziawg.ValidateConfigValue("config line", line) != nil {
			return ""
		}
	}
	return strings.Join(lines, "\n")
}

func (s *SubService) genAmneziaWGLink(inbound *model.Inbound, email string) string {
	var parsed amneziawg.InboundSettings
	if json.Unmarshal([]byte(inbound.Settings), &parsed) != nil || parsed.Server == nil || parsed.Server.PublicKey == "" {
		return ""
	}
	index := findClientIndex(parsed.Clients, email)
	if index < 0 || parsed.Clients[index].PrivateKey == "" {
		return ""
	}
	var links []string
	for _, ep := range wireguardEndpoints(inbound, s.resolveInboundAddress(inbound)) {
		text := amneziaWGConfigText(parsed.Server, &parsed.Clients[index], ep.host, ep.port, inbound.Remark)
		if text != "" {
			links = append(links, "vpn://"+base64.RawURLEncoding.EncodeToString([]byte(text)))
		}
	}
	return strings.Join(links, "\n")
}
