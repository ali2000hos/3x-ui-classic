package service

import (
	"encoding/base64"
	"encoding/json"
	"net/netip"
	"reflect"
	"strings"

	"github.com/mhsanaei/3x-ui/v2/database/model"
	"github.com/mhsanaei/3x-ui/v2/mtproto"
	"github.com/mhsanaei/3x-ui/v2/util/common"
)

// checkInboundSettings refuses changed values the core cannot use. Like
// checkCertificates it leaves values saved earlier editable.
func checkInboundSettings(protocol model.Protocol, oldSettings, newSettings string) error {
	if protocol == model.TrustTunnel || protocol == model.MTProto || protocol == model.TUIC {
		var cfg struct{ Clients []struct{ SessionLimit int } }
		if err := json.Unmarshal([]byte(newSettings), &cfg); err != nil {
			return err
		}
		for _, client := range cfg.Clients {
			if client.SessionLimit < 0 || client.SessionLimit > 65535 || protocol == model.TUIC && client.SessionLimit > 32 {
				return common.NewError("invalid session limit")
			}
		}
	}
	switch protocol {
	case model.SingBox:
		return ValidateSingUsers(newSettings)
	case model.Mieru:
		return validateMieruUsers(newSettings)
	case model.TrustTunnel:
		return validateTrustUsers(newSettings)
	case model.Shadowsocks:
		return checkShadowsocksKey(oldSettings, newSettings)
	case model.WireGuard:
		return checkPeerAddresses(oldSettings, newSettings)
	case model.MASQUE:
		var raw struct{ Clients []model.Client }
		if err := json.Unmarshal([]byte(newSettings), &raw); err != nil {
			return err
		}
		for _, client := range raw.Clients {
			if client.Email == "" || strings.Contains(client.Email, ":") || client.Password == "" {
				return common.NewError("MASQUE requires an email without a colon and a password")
			}
		}
	case model.TUIC:
		return checkTUIC(newSettings)
	case model.AmneziaWG:
		return checkAWG(newSettings)
	case model.MTProto:
		return checkMTProto(newSettings)
	}
	return nil
}

// openProxy tells whether anyone may use the HTTP proxy of an inbound. Xray skips the
// password of HTTP requests when the account list is empty, also on a "mixed" inbound
// that asks for one.
func openProxy(in *model.Inbound) bool {
	var s struct {
		Auth            string
		Accounts, Users []json.RawMessage
	}
	_ = json.Unmarshal([]byte(in.Settings), &s)
	listen := strings.Trim(in.Listen, "[]")
	ip, _ := netip.ParseAddr(listen)
	if ip.IsLoopback() || ip.IsPrivate() || netip.MustParsePrefix("100.64.0.0/10").Contains(ip) || listen == "localhost" || strings.HasPrefix(listen, "/") || strings.HasPrefix(listen, "@") || len(s.Accounts)+len(s.Users) > 0 {
		return false
	}
	return in.Protocol == model.HTTP || (in.Protocol == model.Mixed || in.Protocol == "socks") && s.Auth == "password"
}

// checkOpenProxy refuses to open a proxy to everyone by accident. "mixed" without a password
// stays possible, there it is a choice in the form. One that is open already can be edited.
func checkOpenProxy(old, new *model.Inbound) error {
	if openProxy(new) && !openProxy(old) {
		return common.NewError("without accounts anyone on the internet can use this proxy: add an account or listen on a local address")
	}
	return nil
}

// checkMTProto: a client's id is its FakeTLS secret, and a routed inbound needs a
// port for the SOCKS server in the core.
func checkMTProto(settings string) error {
	var parsed struct {
		RouteThroughXray bool                  `json:"routeThroughXray"`
		RouteXrayPort    int                   `json:"routeXrayPort"`
		Clients          []struct{ ID string } `json:"clients"`
	}
	if err := json.Unmarshal([]byte(settings), &parsed); err != nil {
		return err
	}
	if parsed.RouteThroughXray && (parsed.RouteXrayPort < 1 || parsed.RouteXrayPort > 65535) {
		return common.NewError("routing through Xray needs a free local port")
	}
	seen := map[string]bool{}
	for _, client := range parsed.Clients {
		if !mtproto.ValidSecret(client.ID) {
			return common.NewError("invalid MTProto FakeTLS secret")
		}
		key := strings.ToLower(client.ID[2:34])
		if seen[key] {
			return common.NewError("duplicate Telemt client secret")
		}
		seen[key] = true
	}
	return nil
}

// checkObfsPassword: a salamander password under 4 bytes passes "xray run -test" but fails
// when the listener starts.
func checkObfsPassword(oldStream, newStream string) error {
	short := func(stream string) bool {
		var parsed struct {
			FinalMask struct {
				UDP []struct {
					Type     string
					Settings struct{ Password any }
				}
			}
		}
		_ = json.Unmarshal([]byte(stream), &parsed)
		for _, mask := range parsed.FinalMask.UDP {
			if password, _ := mask.Settings.Password.(string); mask.Type == "salamander" && len(password) < 4 {
				return true
			}
		}
		return false
	}
	if short(newStream) && !short(oldStream) {
		return common.NewError("the obfuscation password needs at least 4 characters")
	}
	return nil
}

// checkShadowsocksKey: a 2022 server key of the wrong length stops the whole core.
func checkShadowsocksKey(oldSettings, newSettings string) error {
	type server struct{ Method, Password string }
	var before, after server
	_ = json.Unmarshal([]byte(oldSettings), &before)
	_ = json.Unmarshal([]byte(newSettings), &after)
	length := map[string]int{"2022-blake3-aes-128-gcm": 16, "2022-blake3-aes-256-gcm": 32, "2022-blake3-chacha20-poly1305": 32}[after.Method]
	if length == 0 || before == after {
		return nil
	}
	if key, err := base64.StdEncoding.DecodeString(after.Password); err != nil || len(key) != length {
		return common.NewErrorf("%s needs a base64 key of %d bytes", after.Method, length)
	}
	return nil
}

// checkPeerAddresses: of two WireGuard peers with overlapping ranges only one gets the traffic.
func checkPeerAddresses(oldSettings, newSettings string) error {
	peers := func(settings string) (lists [][]string) {
		var parsed struct {
			Peers []struct{ AllowedIPs []string }
		}
		_ = json.Unmarshal([]byte(settings), &parsed)
		for _, peer := range parsed.Peers {
			lists = append(lists, peer.AllowedIPs)
		}
		return lists
	}
	before, after := peers(oldSettings), peers(newSettings)
	if reflect.DeepEqual(after, before) || overlappingPeers(before) != nil {
		return nil
	}
	return overlappingPeers(after)
}

func overlappingPeers(lists [][]string) error {
	var seen []netip.Prefix
	for _, list := range lists {
		var own []netip.Prefix
		for _, value := range list {
			prefix, err := netip.ParsePrefix(value)
			if err != nil {
				address, addressErr := netip.ParseAddr(value)
				if addressErr != nil {
					continue // the core reports what it cannot read
				}
				prefix = netip.PrefixFrom(address, address.BitLen())
			}
			for _, other := range seen {
				if prefix.Overlaps(other) {
					return common.NewErrorf("two WireGuard peers have overlapping addresses: %s and %s", other, prefix)
				}
			}
			own = append(own, prefix)
		}
		seen = append(seen, own...)
	}
	return nil
}
