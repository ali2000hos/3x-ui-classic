package service

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/netip"
	"strings"

	"github.com/mhsanaei/3x-ui/v2/database/model"
	"github.com/mhsanaei/3x-ui/v2/internal/amneziawg"
	"github.com/mhsanaei/3x-ui/v2/internal/amneziawgnet"
	"github.com/mhsanaei/3x-ui/v2/xray"
)

// prepareAWG preserves the existing server identity when an update omits it.
// Generate parameters only once, before persisting a new server.
func prepareAWG(old, raw string) (string, error) {
	var settings, previous map[string]any
	if err := json.Unmarshal([]byte(raw), &settings); err != nil {
		return "", err
	}
	if settings == nil {
		return "", fmt.Errorf("AmneziaWG: missing settings")
	}
	_ = json.Unmarshal([]byte(old), &previous)
	server, ok := settings["server"].(map[string]any)
	if !ok {
		if settings["server"] != nil {
			return "", fmt.Errorf("AmneziaWG: invalid server")
		}
		server = map[string]any{}
	}
	saved, _ := previous["server"].(map[string]any)
	if saved == nil {
		if _, set := server["h1"]; !set {
			data, err := json.Marshal(amneziawg.GenerateObfuscation31())
			if err != nil {
				return "", err
			}
			if err = json.Unmarshal(data, &saved); err != nil {
				return "", err
			}
		}
	}
	for k, v := range saved {
		if _, set := server[k]; !set {
			server[k] = v
		}
	}
	if server["subnetIp"] == nil {
		server["subnetIp"] = "10.0.0.0"
	}
	if server["subnetCidr"] == nil {
		server["subnetCidr"] = 24
	}
	if _, err := wireguardKeys(server); err != nil {
		return "", err
	}
	settings["server"] = server
	data, err := json.Marshal(settings)
	if err != nil {
		return "", err
	}
	return prepareWireguard(old, string(data))
}

func checkAWG(raw string) error {
	var parsed amneziawg.InboundSettings
	if err := json.Unmarshal([]byte(raw), &parsed); err != nil {
		return err
	}
	s := parsed.Server
	if s == nil || s.IPv6Enabled {
		return fmt.Errorf("AmneziaWG: IPv4 server required")
	}
	if s.KernelMode {
		if s.RouteThroughXray {
			return fmt.Errorf("kernel mode requires direct NAT")
		}
		if s.ExternalInterface != "" {
			if err := amneziawg.ValidateInterfaceName(s.ExternalInterface); err != nil {
				return err
			}
		}
	}
	if err := amneziawg.ValidateSubnetIPv4(s.SubnetIP, s.SubnetCIDR); err != nil {
		return err
	}
	if s.SubnetCIDR < 1 || s.SubnetCIDR > 30 {
		return fmt.Errorf("AmneziaWG: invalid subnet size")
	}
	if err := amneziawg.ValidateMTU(s.MTU); err != nil {
		return err
	}
	if err := amneziawg.ValidateServerObfuscation(s.Obfuscation()); err != nil {
		return err
	}
	validKey := func(k string) bool {
		data, err := base64.StdEncoding.DecodeString(k)
		return err == nil && len(data) == 32 && base64.StdEncoding.EncodeToString(data) == k
	}
	if !validKey(s.PrivateKey) || !validKey(s.PublicKey) {
		return fmt.Errorf("AmneziaWG: invalid server keys")
	}
	subnet := netip.PrefixFrom(netip.MustParseAddr(s.SubnetIP), s.SubnetCIDR).Masked()
	seen := map[netip.Addr]bool{subnet.Addr(): true, subnet.Addr().Next(): true}
	keys := map[string]bool{s.PublicKey: true}
	for _, client := range parsed.Clients {
		if client.Email == "" || !validKey(client.PublicKey) || keys[client.PublicKey] || (client.PreSharedKey != "" && !validKey(client.PreSharedKey)) || len(client.AllowedIPs) == 0 {
			return fmt.Errorf("AmneziaWG: invalid peer %q", client.Email)
		}
		keys[client.PublicKey] = true
		for _, ip := range client.AllowedIPs {
			p, err := netip.ParsePrefix(ip)
			if err != nil || p.Bits() != 32 || !subnet.Contains(p.Addr()) || seen[p.Addr()] || !subnet.Contains(p.Addr().Next()) {
				return fmt.Errorf("AmneziaWG: invalid or duplicate peer address %q", ip)
			}
			seen[p.Addr()] = true
		}
	}
	return nil
}

func awgInbound(ib *model.Inbound) (*xray.InboundConfig, *amneziawgnet.Desired, error) {
	if ib == nil || ib.Protocol != model.AmneziaWG || !ib.Enable {
		return nil, nil, nil
	}
	if err := checkAWG(ib.Settings); err != nil {
		return nil, nil, err
	}
	inst, ok := amneziawg.InstanceFromInbound(ib)
	if !ok {
		return nil, nil, nil
	}
	blocked := map[string]bool{}
	for _, stat := range ib.ClientStats {
		if !stat.Enable {
			blocked[strings.ToLower(stat.Email)] = true
		}
	}
	peers := inst.Peers[:0]
	var emails []string
	for _, peer := range inst.Peers {
		if !blocked[strings.ToLower(peer.Email)] {
			peers = append(peers, peer)
			emails = append(emails, peer.Email)
		}
	}
	if len(peers) == 0 {
		return nil, nil, nil
	}
	inst.Peers = peers
	if inst.KernelMode {
		return nil, &amneziawgnet.Desired{Instance: inst}, nil
	}
	settings, err := amneziawgnet.SocksInboundSettings(emails, amneziawgnet.SocksPassword())
	if err != nil {
		return nil, nil, err
	}
	port, err := relayPort(ib)
	if err != nil {
		return nil, nil, err
	}
	desired := &amneziawgnet.Desired{Instance: inst, Options: awgOptions(inst.Obfuscation), RelayPort: port}
	relay := &xray.InboundConfig{Tag: ib.Tag, Protocol: "socks", Listen: []byte(`"127.0.0.1"`), Port: port, Settings: settings, Sniffing: []byte(`{"enabled":true,"destOverride":["http","tls","quic","fakedns"],"routeOnly":true}`)}
	return relay, desired, nil
}
