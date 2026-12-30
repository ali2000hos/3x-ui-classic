package sub

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"strings"

	"github.com/mhsanaei/3x-ui/v2/database/model"
	"github.com/mhsanaei/3x-ui/v2/internal/amneziawg"
)

func (s *SubService) wireFiles(subID, host string, p *subProfile) (map[string][]byte, error) {
	if p != nil && (p.ECH == "require" || p.Fragment != nil || p.Chain != "" || p.Warp == "wow") {
		p.omit("wireguard", 1, "standalone files cannot enforce ECH, fragmentation or chaining")
		return nil, errors.New("standalone profiles cannot represent this transport")
	}
	ins, err := s.exportInbounds(subID, p)
	if err != nil {
		return nil, err
	}
	configs := map[string][]byte{}
	counts := exportCounts{}
	add := func(server *amneziawg.ServerSettings, c model.Client, ep wireguardEndpoint, awg bool) {
		protocol := "wireguard"
		if awg {
			protocol = "amneziawg"
		}
		idx := counts.next(protocol)
		if !validWireKey(c.PrivateKey) || !validWireKey(server.PublicKey) || c.PreSharedKey != "" && !validWireKey(c.PreSharedKey) || len(c.AllowedIPs) == 0 || ep.host == "" || ep.port < 1 || ep.port > 65535 {
			p.omit(protocol, idx, "missing or invalid peer keys, addresses or endpoint")
			return
		}
		for _, a := range c.AllowedIPs {
			if _, e := netip.ParsePrefix(a); e != nil {
				p.omit(protocol, idx, "invalid client IP prefix")
				return
			}
		}
		prefix := "wg"
		if awg {
			prefix = "awg"
		}
		name := fmt.Sprintf("%s-%d", prefix, len(configs)+1)
		if p != nil && p.RemoteDNS != "" {
			if addr, e := netip.ParseAddr(p.RemoteDNS); e == nil {
				server.PrimaryDNS = addr.String()
				server.SecondaryDNS = ""
			}
		}
		text := wireConfigText(server, &c, ep.host, ep.port, name, awg)
		if text != "" {
			configs[name+".conf"] = []byte(text + "\n")
		} else {
			p.omit(protocol, idx, "unsafe standalone configuration value")
		}
	}
	if p != nil && p.Warp != "" {
		entry, _, err := warpPeers(ins, p)
		if err != nil {
			return nil, err
		}
		for _, b := range entry.server.reserved {
			if b != 0 {
				p.omit(p.Warp, 1, "standalone files cannot represent nonzero reserved bytes")
				return nil, errors.New("WireGuard configuration cannot carry reserved bytes")
			}
		}
		server := &amneziawg.ServerSettings{PublicKey: entry.server.publicKey, MTU: 1280, ClientAllowedIPs: "0.0.0.0/0, ::/0", Jc: 5, Jmin: 50, Jmax: 100}
		for _, ep := range warpEndpoints(entry, p) {
			add(server, entry.client, ep, p.Warp == "warp-pro")
		}
		return configs, nil
	}
	local := *s
	local.address = host
	for _, in := range ins {
		var server *amneziawg.ServerSettings
		switch in.Protocol {
		case model.AmneziaWG:
			var cfg amneziawg.InboundSettings
			if json.Unmarshal([]byte(in.Settings), &cfg) != nil || cfg.Server == nil {
				p.omit(string(in.Protocol), counts.next(string(in.Protocol)), "invalid AmneziaWG server settings")
				continue
			}
			server = cfg.Server
		case model.WireGuard:
			wg, ok := readWireguardServer(in)
			if !ok || len(wg.finalmask) > 0 {
				p.omit(string(in.Protocol), counts.next(string(in.Protocol)), "invalid WireGuard settings or unsupported FinalMask")
				continue
			}
			server = &amneziawg.ServerSettings{PublicKey: wg.publicKey, MTU: wg.mtu, ClientAllowedIPs: "0.0.0.0/0, ::/0"}
		default:
			continue
		}
		clients, err := subscriptionClients(in)
		if err != nil {
			return nil, err
		}
		for _, c := range clients {
			if strings.TrimSpace(c.Email) == "" {
				p.omit(string(in.Protocol), counts.next(string(in.Protocol)), "missing peer identifier")
				continue
			}
			for _, ep := range wireguardEndpoints(in, local.resolveInboundAddress(in)) {
				add(server, c, ep, in.Protocol == model.AmneziaWG)
			}
		}
	}
	return configs, nil
}
