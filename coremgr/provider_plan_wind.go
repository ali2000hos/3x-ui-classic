package coremgr

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"maps"
	"net/netip"
	"strconv"
	"strings"

	"github.com/mhsanaei/3x-ui/v2/internal/util/wireguard"
)

const windSessionVersion = "1.5.51-4"
const windWGVersion = "1.5.51-3"

func (m *Manager) WindscribeWireGuardLoginAvailable() bool {
	s, ok := m.WSNetStatus()
	return ok && (s.Active == windWGVersion || s.Active == windSessionVersion)
}

func (m *Manager) WindscribeSessionAvailable() bool {
	s, ok := m.WSNetStatus()
	return ok && s.Active == windSessionVersion
}

type windInventory struct {
	PortMap []struct {
		Heading, Use string
		Ports        []string
	}
	Locations []struct {
		Country     string `json:"country_code"`
		Datacenters []struct {
			ID, Status int
			Premium    *int
			City       string
			Key        string `json:"wg_pubkey"`
		}
	}
	Nodes []struct {
		DC           int `json:"dc_id"`
		IP, IP2, IP3 string
		FD           int
	}
	Config struct {
		PresharedKey, AllowedIPs, AllowedIPsV6 string
		HashedCIDR, HashedCIDRv6               []string
	}
}

// WSNet returns the account's server inventory separately from its location metadata.
func (r windResponse) peers() []wgPlanPeer {
	var port uint16
	var use string
	for _, item := range r.PortMap {
		if strings.EqualFold(item.Heading, "WireGuard") {
			for _, raw := range item.Ports {
				if p, e := strconv.ParseUint(raw, 10, 16); e == nil && p != 0 {
					port, use = uint16(p), item.Use
					break
				}
			}
		}
	}
	if port == 0 {
		return nil
	}
	centers := map[int]wgPlanPeer{}
	for _, loc := range r.Locations {
		for _, dc := range loc.Datacenters {
			if dc.ID > 0 && dc.Status == 1 && dc.Premium != nil && (*dc.Premium == 0 || *dc.Premium == 1 && r.Premium) {
				centers[dc.ID] = wgPlanPeer{RelayLocation{"", strings.ToUpper(loc.Country), dc.City}, port, dc.Key}
			}
		}
	}
	var peers []wgPlanPeer
	seen := map[string]bool{}
	for _, node := range r.Nodes {
		p, ok := centers[node.DC]
		switch use {
		case "ip":
			p.Host = node.IP
		case "ip2":
			p.Host = node.IP2
		case "ip3":
			p.Host = node.IP3
		default:
			return nil
		}
		if ok && node.FD == 0 && !seen[p.Host] && p.valid() {
			peers = append(peers, p)
			seen[p.Host] = true
		}
	}
	return peers
}

// Match Desktop-App GetWireGuardConfig. IPv4 uses the low host bits of the
// first SHA256 word, IPv6 uses the leading digest bits after the network.
func windAddress(prefix string, digest [32]byte, v4 bool) (string, error) {
	subnet, e := netip.ParsePrefix(prefix)
	if e != nil || subnet.Addr().Is4() != v4 || subnet.Addr().Is4In6() {
		return "", errWindLogin
	}
	b := subnet.Masked().Addr().AsSlice()
	for bit := subnet.Bits(); bit < len(b)*8; bit++ {
		k := bit - subnet.Bits()
		if v4 {
			k = bit
		}
		if digest[k/8]&(128>>(k%8)) != 0 {
			b[bit/8] |= 128 >> (bit % 8)
		}
	}
	addr, _ := netip.AddrFromSlice(b)
	return netip.PrefixFrom(addr, addr.BitLen()).String(), nil
}

func (r windResponse) wgProfile(private, public string, p wgPlanPeer) (string, error) {
	cfg := r.Config
	key, e := base64.StdEncoding.Strict().DecodeString(public)
	if e != nil || len(key) != 32 || len(cfg.HashedCIDR) == 0 || !nordWireGuardKey(cfg.PresharedKey) {
		return "", errWindLogin
	}
	hash := sha256.Sum256(key)
	addr, e := windAddress(cfg.HashedCIDR[0], hash, true)
	if e != nil {
		return "", e
	}
	allowed := cfg.AllowedIPs
	if len(cfg.HashedCIDRv6) > 0 && cfg.AllowedIPsV6 != "" {
		a, e := windAddress(cfg.HashedCIDRv6[0], hash, false)
		if e != nil {
			return "", e
		}
		addr += ", " + a
		allowed += ", " + cfg.AllowedIPsV6
	}
	for v := range strings.SplitSeq(allowed, ",") {
		if _, e := netip.ParsePrefix(strings.Trim(v, " ")); e != nil {
			return "", errWindLogin
		}
	}
	profile := fmt.Sprintf("[Interface]\nPrivateKey = %s\nAddress = %s\nDNS = 10.255.255.1\n[Peer]\nPublicKey = %s\nPresharedKey = %s\nAllowedIPs = %s\nEndpoint = %s:%d\n", private, addr, p.Key, cfg.PresharedKey, allowed, p.Host, p.Port)
	if _, _, e = providerWireGuard(profile); e != nil {
		return "", errWindLogin
	}
	return profile, nil
}

func (m *Manager) startWindPlan(f *providerFlow, i Instance) error {
	f.planOwner = strings.ToLower(strings.TrimSpace(f.username))
	original, e := m.existingPlanProfile(i, f.planOwner)
	if e != nil {
		return e
	}
	if original != "" {
		f.profile, f.attempt, f.url = original, "refresh", "providerRefresh"
		return nil
	}
	f.url = "providerCreate"
	f.profile, f.attempt, e = wireguard.GenerateWireguardKeypair()
	return e
}

func finishWindPlan(f *providerFlow, r windResponse) error {
	list := r.peers()
	data, e := json.Marshal(list)
	if e != nil || len(list) == 0 || len(data) > 4<<20 {
		return errPlan
	}
	if f.url == "providerCreate" {
		f.profile, e = r.wgProfile(f.profile, f.attempt, list[0])
		if e != nil {
			return e
		}
	}
	f.plan = string(data)
	f.username, f.challenge, f.attempt = "", "", ""
	return nil
}

func (m *Manager) windPlanAction(f *providerFlow, i Instance, action, relay string) (string, error) {
	if action == "providerRelays" {
		return wgPlanLocations(f.plan, relay == "locations")
	}
	if f.url != action {
		return "", errWindLogin
	}
	if e := m.checkPlanSave(action, i); e != nil {
		return "", e
	}
	peers, e := wgPlanPeers(f.plan)
	if e != nil {
		return "", e
	}
	i.Options = maps.Clone(i.Options)
	i.Options["profile"] = f.profile
	if action == "providerCreate" {
		if relay == "" {
			relay = peers[0].Host
		}
		var selected wgPlanPeer
		for _, p := range peers {
			if relay == p.Host {
				selected = p
				break
			}
		}
		if selected.Host == "" {
			return "", errPlan
		}
		i, _, e = replaceWGPeer(i, selected.RelayLocation, selected.Host+":"+strconv.Itoa(int(selected.Port)), selected.Key, "")
		if e != nil {
			return "", e
		}
	}
	i.Options["plan"] = f.plan
	return m.saveSessionPlan(action, i, f, len(peers))
}
