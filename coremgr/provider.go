package coremgr

import (
	"encoding/json"
	"errors"
	"net"
	"slices"
	"strconv"
	"strings"
	"unicode"
)

const VPN = "vpn"

// Provider names describe profile families. They never select a remote
// endpoint or confer access to a provider's account.
type VPNProvider struct {
	ID, Title, Kind, Portal, Limit string
	Methods                        []string
}

func Providers() []VPNProvider {
	wg := []string{"wireguard", "openvpn"}
	return []VPNProvider{
		{"mullvad", "Mullvad", VPN, "https://mullvad.net/en/account/wireguard-config", "LWO v1 and v2. Obfuscated endpoints must match the selected relay. Internal SOCKS requires a connected tunnel.", []string{"wireguard", "lwo", "shadowsocks", "quic", "udp2tcp", "wg-socks"}},
		{"proton", "Proton VPN", VPN, "https://account.protonvpn.com/", "OpenVPN with service credentials. WG TCP requires its own endpoint. ProTun and Stealth unavailable.", []string{"wireguard", "openvpn", "wg-tcp"}},
		{"windscribe", "Windscribe", VPN, "https://windscribe.com/getconfig/wireguard", "HTTP or SOCKS5 requires an isolated, already signed-in Windscribe app gateway on loopback with sharing only while connected. IKEv2 requires the isolated local gateway. Experimental Stealth and WStunnel require an authorized TLS endpoint, matching public certificate and OpenVPN TCP profile.", []string{"wireguard", "openvpn", "stealth", "wstunnel", "http", "socks5", "ikev2"}},
		{"surfshark", "Surfshark", VPN, "https://my.surfshark.com/", "OpenVPN with service credentials. IKEv2 requires the isolated local gateway. Dausos unavailable. NoBorders and Camouflage are not independent transports.", []string{"wireguard", "openvpn", "ikev2"}},
		{"nord", "NordVPN", VPN, "https://my.nordaccount.com/", "NordLynx-compatible WireGuard, OpenVPN, SOCKS or isolated IKEv2 gateway. No NordWhisper.", []string{"wireguard", "openvpn", "socks5", "ikev2"}},
		{"express", "ExpressVPN", VPN, "https://www.expressvpn.com/sign-in", "Use an authorized manual export. Lightway, Turbo and app-managed keys unavailable.", wg},
		{"torguard", "TorGuard", VPN, "https://torguard.net/clientarea.php", "VPN service credentials for WireGuard or OpenVPN. V2Ray accepts an HTTPS subscription or share links. Plan restrictions apply.", []string{"wireguard", "openvpn", "openconnect", "socks5", "http", "https", "v2ray"}},
		{"custom", "Custom VPN", VPN, "", "User-supplied profiles only.", []string{"wireguard", "openvpn", "openconnect", "socks5", "http", "https", "v2ray", "ikev2"}},
		{"firefox", "Firefox VPN", "firefox", "https://support.mozilla.org/en-US/kb/built-in-vpn", "Unofficial Arman. Firefox built-in VPN, separate from Mozilla VPN. TCP web ports only. Transport preference may fall back.", []string{"firefox-h2", "firefox-h1", "firefox-h3"}},
		{"warp", "WARP", "aether", "", "Aether", slices.DeleteFunc(slices.Clone(aetherModes), func(m string) bool { return m == "psiphon" })},
		{"psiphon", "Psiphon", "aether", "", "Aether", []string{"psiphon"}},
		{"vpngate", "VPN Gate", VPN, "https://www.vpngate.net/en/", "No account. Relays of the University of Tsukuba project and of volunteers.", []string{"openvpn"}},
	}
}

func ProviderOf(i Instance) (string, string) {
	switch i.Kind {
	case "firefox":
		return "firefox", i.Options["method"]
	case "aether":
		if i.Options["mode"] == "psiphon" {
			return "psiphon", "psiphon"
		}
		if i.Options["mode"] == "" {
			return "warp", "masque-h3"
		}
		return "warp", i.Options["mode"]
	case VPN:
		return i.Options["provider"], i.Options["method"]
	}
	return "", ""
}

// Supplied by the existing subscription converter at application startup.
// Only local share links are accepted here. Never fetch a URL during validation.
var ProviderLinks func(string) (string, error)

func registerVPN() {
	Register(Driver{Kind: VPN, Title: "VPN", Releases: drivers[SingBox].Releases,
		Fields: []Field{
			{Key: "provider", Label: "Provider"}, {Key: "method", Label: "Protocol"},
			{Key: "accountID", Label: "Account ID"}, {Key: "credentialSource", Label: "Credential source"}, {Key: "revoked", Label: "Revoked"},
			{Key: "account", Label: "Account label"}, {Key: "country", Label: "Country"}, {Key: "city", Label: "City"},
			{Key: "profile", Label: "Profile", Secret: true}, {Key: "extra", Label: "Connection credentials or transport JSON", Secret: true},
		}, Proxy: func(Instance) bool { return true },
		Validate: func(i Instance) error { _, _, err := providerConfig(i, false); return err },
		Prepare: func(i Instance, dir, bin string) (Launch, error) {
			raw, close, err := providerConfig(i, true)
			if err != nil {
				return Launch{}, err
			}
			return Launch{Args: []string{"run", "-D", dir, "-c", "stdin"}, Env: []string{"LD_LIBRARY_PATH=" + bin}, stdin: raw, cleanup: close}, nil
		}})
}

func providerConfig(i Instance, start bool) (string, func(), error) {
	o := i.Options
	id, method := ProviderOf(i)
	bad := errors.New("invalid or incompatible VPN profile")
	if i.Kind != VPN || !slices.ContainsFunc(Providers(), func(p VPNProvider) bool { return p.Kind == VPN && p.ID == id && slices.Contains(p.Methods, method) }) {
		return "", nil, bad
	}
	for k, v := range o {
		switch k {
		case "account", "country", "city":
			if len(v) > 96 || strings.IndexFunc(v, unicode.IsControl) >= 0 {
				return "", nil, bad
			}
		case "planFeed", "planSession", "planHours", "planStatus", "planAttempt", "planUsed", "planLimit", "plan", "planOwner", "planUpdated", "planServers", "provider", "method", "profile", "extra", "credentialSource", "accountID", "revoked":
		default:
			return "", nil, bad
		}
	}
	raw, extra := strings.TrimSpace(o["profile"]), o["extra"]
	if id == "torguard" && method == "wireguard" && extra != "" {
		if !tgDynamicSupported(i) {
			return "", nil, bad
		}
		extra = ""
	}
	if raw == "" || len(raw) > 128<<10 || len(extra) > 16<<10 {
		return "", nil, bad
	}
	route := map[string]any{"final": "vpn"}
	cfg := map[string]any{"log": map[string]bool{"disabled": true}, "inbounds": []any{map[string]any{"type": "socks", "listen": "127.0.0.1", "listen_port": i.Port}}, "route": route}
	var cleanup func()
	switch method {
	case "http", "https", "socks5", "ikev2":
		proxy := method
		if method == "ikev2" {
			proxy = "socks5"
		}
		u, err := providerProxy(proxy, raw)
		if err != nil || extra != "" {
			return "", nil, bad
		}
		if method == "ikev2" {
			if u["server"] != "127.0.0.1" || u["server_port"] == i.Port || u["server_port"].(int) < 1024 || u["username"] == "" || u["password"] == "" {
				return "", nil, errors.New("use the authenticated IKEv2 sidecar on 127.0.0.1 and a separate high port")
			}
			u["network"] = "tcp"
		} else if id == "windscribe" {
			host, _ := u["server"].(string)
			if !net.ParseIP(host).IsLoopback() || u["server_port"] == i.Port || u["username"] != "" || u["password"] != "" {
				return "", nil, errors.New("use a separate loopback port of the authenticated Windscribe gateway without website credentials")
			}
		}
		cfg["outbounds"] = []any{u}
	case "v2ray":
		if ProviderLinks == nil || extra != "" && !validFeedURL(extra) {
			return "", nil, bad
		}
		for line := range strings.SplitSeq(raw, "\n") {
			if strings.TrimSpace(line) == "" {
				continue
			}
			scheme, _, ok := strings.Cut(strings.TrimSpace(line), "://")
			if !ok || !slices.Contains([]string{"vmess", "vless", "trojan", "ss"}, scheme) {
				return "", nil, bad
			}
		}
		data, err := ProviderLinks(raw)
		var nodes []map[string]any
		if err != nil || json.Unmarshal([]byte(data), &nodes) != nil || len(nodes) < 1 || len(nodes) > 32 {
			return "", nil, bad
		}
		if i.resolvedPeer != "" {
			if len(nodes) != 1 || nodes[0] == nil {
				return "", nil, bad
			}
			pinSubscriptionPeer(nodes[0], i.resolvedPeer)
		}
		tags := []string{}
		for n, node := range nodes {
			if node == nil {
				return "", nil, bad
			}
			tag := "server-" + strconv.Itoa(n)
			node["tag"] = tag
			tags = append(tags, tag)
		}
		if len(nodes) == 1 {
			nodes[0]["tag"] = "vpn"
		} else {
			nodes = append(nodes, map[string]any{"type": "urltest", "tag": "vpn", "outbounds": tags, "interval": "5m", "url": "https://www.gstatic.com/generate_204"})
		}
		cfg["outbounds"] = nodes
	default:
		base, credentials := method, extra
		switch method {
		case "lwo", "wg-tcp", "quic", "shadowsocks", "udp2tcp":
			base, credentials = "wireguard", ""
		case "wg-socks":
			base = "wireguard"
		}
		var ep map[string]any
		var err error
		if id == "windscribe" && (method == "stealth" || method == "wstunnel") {
			ep, cleanup, err = windOpenVPN(method, raw, extra, start)
		} else {
			ep, err = providerEndpoint(base, raw, credentials)
		}
		if err != nil {
			return "", nil, err
		}
		if i.remoteIndex != 0 {
			remotes, _ := ep["servers"].([]any)
			if base != "openvpn" || i.remoteIndex < 1 || i.remoteIndex > len(remotes) {
				return "", nil, bad
			}
			delete(ep, "servers")
			delete(ep, "remote_random")
			for k, v := range remotes[i.remoteIndex-1].(map[string]any) {
				ep[k] = v
			}
		}
		if id == "vpngate" {
			ep["auth_retry"] = "nointeract" // a full relay answers like a wrong password: try the next one
			ep["data_ciphers"] = []string{"AES-128-GCM", "AES-256-GCM", "AES-128-CBC"}
		}
		cfg["endpoints"] = []any{ep}
		dns := map[string]any{"tag": "inside", "type": "udp", "server": "1.1.1.1", "detour": "vpn"}
		if id == "vpngate" {
			dns["type"] = "tcp" // a busy relay drops packets, and a lost UDP question costs ten seconds
		}
		if base == "wireguard" {
			if ip := providerDNS(raw); ip != "" {
				dns["server"] = ip
			}
			if method == "wg-socks" {
				cfg["outbounds"] = []any{map[string]any{"type": "socks", "tag": "internal", "server": "10.64.0.1", "server_port": 1080, "detour": "vpn", "network": "tcp"}}
				route["final"] = "internal"
			} else if base != method {
				peer := ep["peers"].([]any)[0].(map[string]any)
				ep["mtu"] = 1280
				cleanup, err = mullvadTransport(method, peer, o, start)
				if err != nil {
					return "", nil, err
				}
			}
		}
		// Resolve payload domains through the tunnel. Provider bootstrap
		// addresses may use the host resolver before the tunnel exists.
		cfg["dns"] = map[string]any{"servers": []any{dns, map[string]any{"type": "local", "tag": "bootstrap"}}, "final": "inside"}
		route["default_domain_resolver"] = "bootstrap"
		route["rules"] = []any{map[string]any{"action": "resolve", "server": "inside"}}
	}
	b, err := json.Marshal(cfg)
	if err != nil {
		if cleanup != nil {
			cleanup()
		}
		return "", nil, bad
	}
	return string(b), cleanup, nil
}

func providerProxy(method, raw string) (map[string]any, error) {
	var p struct{ Server, Username, Password string }
	if !providerJSON(raw, &p) || !validPaqetTarget(p.Server) || len(p.Username) > 255 || len(p.Password) > 255 || (p.Username == "") != (p.Password == "") || strings.ContainsAny(p.Username+p.Password, "\r\n\x00") {
		return nil, errors.New("expected a proxy server and matching credentials")
	}
	host, port, _ := net.SplitHostPort(p.Server)
	n, _ := strconv.Atoi(port)
	node := map[string]any{"type": "http", "tag": "vpn", "server": host, "server_port": n, "username": p.Username, "password": p.Password}
	if method == "socks5" {
		node["type"] = "socks"
		node["version"] = "5"
	}
	if method == "https" {
		node["tls"] = map[string]any{"enabled": true, "server_name": host}
	}
	return node, nil
}

// Check the local prerequisites before allocating a device at a provider.
// ConfirmedAction rechecks them after the network request.
func (m *Manager) CheckProviderCreate(i Instance) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed || i.Kind != VPN {
		return errors.New("invalid VPN instance")
	}
	if !valid.MatchString(i.Name) || singName(i.Name) || reservedServerName(i.Name) || matchesServer(Instance{Name: i.Name, Kind: MieruServer}) {
		return errors.New("invalid instance name")
	}
	if i.Port != 0 && (i.Port < 1024 || i.Port > 65535) {
		return errors.New("port must be 1024 to 65535, or 0 for automatic")
	}
	if _, found := m.instances[i.Name]; found {
		return errors.New("name taken")
	}
	if len(m.profiles("")) >= maxProfiles {
		return errProfiles
	}
	for _, other := range m.instances {
		if i.Port != 0 && slices.Contains(instancePorts(other), i.Port) {
			return errors.New("port already assigned")
		}
	}
	release, e := find(VPN, i.Version)
	if e != nil || verify(m.bin(VPN, i.Version), release) != nil {
		return errors.New("install verified version first")
	}
	return nil
}
