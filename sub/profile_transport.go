package sub

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"maps"
	"net"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"

	"github.com/mhsanaei/3x-ui/v2/database/model"
	"github.com/mhsanaei/3x-ui/v2/internal/amneziawg"
	"github.com/mhsanaei/3x-ui/v2/util/json_util"
	"github.com/mhsanaei/3x-ui/v2/web/entity"
	"github.com/mhsanaei/3x-ui/v2/web/service"
)

// Count attempted configurations within each protocol, including the ones omitted.
type exportCounts map[string]int

func (counts exportCounts) next(protocol string) int {
	if counts == nil {
		return 0
	}
	counts[protocol]++
	return counts[protocol]
}

func (p *subProfile) checkECH(raw, sni string) string {
	if p != nil && p.ECH == "off" {
		return ""
	}
	if raw == "" && p != nil && p.ECH == "require" {
		return "profile requires ECH on this endpoint"
	}
	if !service.ValidClientECH(raw, sni) {
		return "invalid client ECH configuration"
	}
	return ""
}

func firstHop(out map[string]any) error {
	stream, _ := out["streamSettings"].(map[string]any)
	if stream == nil {
		stream = map[string]any{}
		out["streamSettings"] = stream
	}
	socket, _ := stream["sockopt"].(map[string]any)
	if socket == nil {
		socket = map[string]any{}
		stream["sockopt"] = socket
	}
	if socket["dialerProxy"] != nil && socket["dialerProxy"] != "direct_out" {
		return errors.New("profile conflicts with existing dialerProxy")
	}
	socket["dialerProxy"] = "first-hop"
	return nil
}

// The first hop must be present in the same active subscription, never in the panel's own outbounds.
func (s *SubJsonService) chainMembers(members []balancerMember, name string) ([]balancerMember, error) {
	var hop json_util.RawMessage
	var result []balancerMember
	for _, m := range members {
		if m.inbound != name {
			continue
		}
		var c struct{ Outbounds []map[string]any }
		if hop != nil || json.Unmarshal(m.config, &c) != nil || len(c.Outbounds) == 0 || c.Outbounds[0] == nil {
			return nil, errors.New("ambiguous chain first hop")
		}
		first := c.Outbounds[0]
		first["tag"] = "first-hop"
		hop, _ = json.Marshal(first)
	}
	if hop == nil || len(members) < 2 {
		return nil, errors.New("chain requires one first hop and at least one exit")
	}
	s.defaultOutbounds = append(slices.Clone(s.defaultOutbounds), hop)
	for _, m := range members {
		if m.inbound == name {
			continue
		}
		var config map[string]any
		if err := json.Unmarshal(m.config, &config); err != nil {
			return nil, err
		}
		out, _ := config["outbounds"].([]any)
		if len(out) == 0 {
			return nil, errors.New("missing chain exit")
		}
		last, _ := out[0].(map[string]any)
		if last == nil {
			return nil, errors.New("invalid chain exit")
		}
		if err := firstHop(last); err != nil {
			return nil, err
		}
		config["outbounds"] = append(out, hop)
		m.config, _ = json.Marshal(config)
		result = append(result, m)
	}
	return result, nil
}

type warpPeer struct {
	client model.Client
	server wireguardServer
	ep     wireguardEndpoint
}

func validWireKey(s string) bool {
	b, err := base64.StdEncoding.DecodeString(s)
	return err == nil && len(b) == 32 && base64.StdEncoding.EncodeToString(b) == s
}

func parseWarpPeer(link string) (warpPeer, bool) {
	var w warpPeer
	u, err := url.Parse(link)
	if err != nil || (u.Scheme != "wireguard" && u.Scheme != "wg") || (!entity.ValidDNSName(u.Hostname()) && net.ParseIP(u.Hostname()) == nil) || u.Path != "" || u.User == nil || !validLinkPort(u.Port()) {
		return w, false
	}
	if _, password := u.User.Password(); password {
		return w, false
	}
	q, err := url.ParseQuery(u.RawQuery)
	if err != nil {
		return w, false
	}
	for _, vs := range q {
		if len(vs) != 1 {
			return w, false
		}
	}
	w.client.PrivateKey = u.User.Username()
	w.server.publicKey = q.Get("publickey")
	if !validWireKey(w.client.PrivateKey) || !validWireKey(w.server.publicKey) {
		return w, false
	}
	w.client.AllowedIPs = strings.Split(q.Get("address"), ",")
	if len(w.client.AllowedIPs) > 2 {
		return w, false
	}
	families := map[int]bool{}
	for _, s := range w.client.AllowedIPs {
		prefix, e := netip.ParsePrefix(s)
		if e != nil || families[prefix.Addr().BitLen()] {
			return w, false
		}
		families[prefix.Addr().BitLen()] = true
	}
	w.server.mtu = 1280
	w.client.KeepAlive = 5
	if reserved := q.Get("reserved"); reserved != "" {
		for _, part := range strings.Split(reserved, ",") {
			n, e := strconv.ParseUint(part, 10, 8)
			if e != nil {
				return w, false
			}
			w.server.reserved = append(w.server.reserved, int(n))
		}
		if len(w.server.reserved) != 3 {
			return w, false
		}
	}
	w.ep.host = u.Hostname()
	w.ep.port, _ = strconv.Atoi(u.Port())
	return w, true
}

// Only per-client direct links can supply credentials. Never reuse the host WARP account.
func warpPeers(inbounds []*model.Inbound, p *subProfile) (warpPeer, warpPeer, error) {
	var entry, exit warpPeer
	var emails []string
	for _, in := range inbounds {
		clients, err := subscriptionClients(in)
		if err != nil {
			return entry, exit, err
		}
		for _, c := range clients {
			if c.Email != "" {
				emails = append(emails, c.Email)
			}
		}
	}
	rows, err := (&service.ClientExtrasService{}).ExternalLinks(emails...)
	if err != nil {
		return entry, exit, err
	}
	for _, r := range rows {
		if r.Kind != model.ExternalLinkKindLink {
			continue
		}
		dest := &entry
		if p.Warp == "wow" && r.Remark == "profile:wow" {
			dest = &exit
		} else if r.Remark != "profile:warp" {
			continue
		}
		peer, ok := parseWarpPeer(r.Value)
		if !ok || dest.ep.host != "" {
			p.omit(p.Warp, 1, "invalid or duplicate WARP assignment")
			return entry, exit, errors.New("invalid or duplicate WARP assignment")
		}
		*dest = peer
	}
	if entry.ep.host == "" || p.Warp == "wow" && (exit.ep.host == "" || exit.client.PrivateKey == entry.client.PrivateKey) {
		p.omit(p.Warp, 1, "missing distinct WARP peer assignment")
		return entry, exit, errors.New("missing distinct WARP peer assignment")
	}
	return entry, exit, nil
}

// Only replace destination addresses. Credentials and reserved bytes are scoped to the subscriber.
func warpEndpoints(w warpPeer, p *subProfile) []wireguardEndpoint {
	if len(p.WarpEndpoints) == 0 {
		return []wireguardEndpoint{w.ep}
	}
	var endpoints []wireguardEndpoint
	for _, address := range p.WarpEndpoints { // validated by ParseSubProfiles
		host, port, _ := net.SplitHostPort(address)
		n, _ := strconv.Atoi(port)
		endpoints = append(endpoints, wireguardEndpoint{host: host, port: n})
	}
	return endpoints
}

func warpProxies(inbounds []*model.Inbound, p *subProfile) ([]map[string]any, error) {
	entry, exit, err := warpPeers(inbounds, p)
	if err != nil {
		return nil, err
	}
	s := NewSubClashService(NewSubService(false, "-ieo"))
	proxy := func(w warpPeer, name string) []map[string]any {
		return s.wireguardPeerProxies(&model.Inbound{Remark: name, Port: w.ep.port}, w.client, w.ep.host, w.server)
	}
	var result []map[string]any
	if p.Warp == "wow" {
		result = proxy(entry, p.Name+"-entry")
		entry = exit
	}
	for _, ep := range warpEndpoints(entry, p) {
		entry.ep = ep
		result = append(result, proxy(entry, p.Name)...)
	}
	if p.Warp == "warp-pro" {
		for _, row := range result {
			row["amnezia-wg-option"] = awgClashOptions(amneziawg.Obfuscation31{Jc: 5, Jmin: 50, Jmax: 100, H1: "1", H2: "2", H3: "3", H4: "4"})
		}
	}
	return result, nil
}

func (s *SubJsonService) warpJSON(ins []*model.Inbound, p *subProfile) (string, error) {
	entry, exit, err := warpPeers(ins, p)
	if err != nil {
		return "", err
	}
	if p.Warp == "warp-pro" {
		noises := []any{}
		for range 5 {
			noises = append(noises, map[string]any{"rand": "50-100", "randRange": "0-255", "delay": "1-5"})
		}
		entry.server.finalmask = map[string]any{"udp": []any{map[string]any{"type": "noise", "settings": map[string]any{"reset": "30-60", "noise": noises}}}}
	}
	local := *s
	if p.Warp == "wow" {
		first := s.wireguardOutbound(entry.client, entry.server, entry.ep)
		first["tag"] = "first-hop"
		raw, err := json.Marshal(first)
		if err != nil {
			return "", err
		}
		local.defaultOutbounds = append([]json_util.RawMessage{raw}, s.defaultOutbounds...)
		entry = exit
	}
	var configs []json_util.RawMessage
	var members []balancerMember
	eps := warpEndpoints(entry, p)
	for i, ep := range eps {
		out := s.wireguardOutbound(entry.client, entry.server, ep)
		if p.Warp == "wow" {
			if err = firstHop(out); err != nil {
				return "", err
			}
		}
		outbound, err := json.Marshal(out)
		if err != nil {
			return "", err
		}
		config := maps.Clone(s.configJson)
		name := p.Name
		if len(eps) > 1 {
			name += "-" + strconv.Itoa(i+1)
		}
		config["outbounds"], config["remarks"] = append([]json_util.RawMessage{outbound}, local.defaultOutbounds...), name
		raw, err := json.Marshal(config)
		if err != nil {
			return "", err
		}
		configs = append(configs, raw)
		members = append(members, balancerMember{name, raw})
	}
	if bal := local.balancerConfig(members); bal != nil {
		configs = append([]json_util.RawMessage{bal}, configs...)
	}
	return encodeConfigs(configs)
}
