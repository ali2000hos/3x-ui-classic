package coremgr

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/hamedsanaei/openvpn-go/client"
	"github.com/hamedsanaei/openvpn-go/profile"
)

func providerCredentials(extra string) (*client.Credentials, error) {
	var c client.Credentials
	if len(extra) > 4096 || !utf8.ValidString(extra) || !providerJSON(extra, &c) || c.Username == "" || c.Password == "" || len(c.Username) > 255 || len(c.Password) > 255 || strings.ContainsAny(c.Username+c.Password, "\r\n\x00") {
		return nil, errors.New("expected JSON username and password")
	}
	return &c, nil
}

// Build only userspace endpoints. Never pass an imported config, path or
// script through to sing-box. Returned maps contain secrets, including keys.
func providerEndpoint(method, raw, extra string) (map[string]any, error) {
	if len(raw) == 0 || len(raw) > 128<<10 || !utf8.ValidString(raw) || strings.ContainsRune(raw, 0) {
		return nil, errors.New("invalid VPN profile size or encoding")
	}
	raw = strings.TrimPrefix(raw, "\uFEFF")
	var credentials *client.Credentials
	if extra != "" {
		var err error
		credentials, err = providerCredentials(extra)
		if err != nil {
			return nil, err
		}
	}
	switch method {
	case "wireguard":
		if credentials != nil {
			return nil, errors.New("WireGuard does not accept credentials")
		}
		ep, _, err := providerWireGuard(raw)
		return ep, err
	case "openvpn":
		return providerOpenVPN(raw, credentials)
	case "openconnect":
		return providerOpenConnect(raw, credentials)
	}
	return nil, errors.New("unsupported provider method")
}

func providerJSON(raw string, dest any) bool {
	d := json.NewDecoder(strings.NewReader(raw))
	d.DisallowUnknownFields()
	return json.Valid([]byte(raw)) && d.Decode(dest) == nil
}

func providerDNS(raw string) string {
	if len(raw) > 128<<10 || !utf8.ValidString(raw) || strings.ContainsRune(raw, 0) {
		return ""
	}
	_, dns, _ := providerWireGuard(strings.TrimPrefix(raw, "\uFEFF"))
	return dns
}

func providerWireGuard(raw string) (map[string]any, string, error) {
	bad := errors.New("expected one WireGuard interface and peer with valid keys, address, allowed IPs and endpoint")
	fields := map[string]string{}
	section := ""
	for line := range strings.SplitSeq(raw, "\n") {
		line, _, _ = strings.Cut(line, "#")
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		if line == "[Interface]" && section == "" || line == "[Peer]" && section == "[Interface]" {
			section = line
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		k, v = strings.ToLower(strings.TrimSpace(k)), strings.TrimSpace(v)
		if !ok || v == "" {
			return nil, "", bad
		}
		switch k {
		case "privatekey", "address", "dns", "mtu":
			if section != "[Interface]" {
				return nil, "", bad
			}
		case "publickey", "presharedkey", "endpoint", "allowedips", "persistentkeepalive":
			if section != "[Peer]" {
				return nil, "", bad
			}
		default:
			return nil, "", errors.New("unsupported WireGuard option, hooks and host networking are disabled")
		}
		if fields[k] != "" {
			if k != "address" && k != "dns" && k != "allowedips" {
				return nil, "", bad
			}
			if strings.Count(fields[k], ",") >= 255 {
				return nil, "", bad
			}
			v = fields[k] + "," + v
		}
		fields[k] = v
	}
	for _, k := range []string{"privatekey", "publickey", "presharedkey"} {
		if k == "presharedkey" && fields[k] == "" {
			continue
		}
		key, err := base64.StdEncoding.Strict().DecodeString(fields[k])
		if err != nil || len(key) != 32 || len(fields[k]) != 44 || [32]byte(key) == [32]byte{} {
			return nil, "", bad
		}
	}
	if !validPaqetTarget(fields["endpoint"]) {
		return nil, "", bad
	}
	host, p, _ := net.SplitHostPort(fields["endpoint"])
	port, _ := strconv.Atoi(p)
	peer := map[string]any{"address": host, "port": port, "public_key": fields["publickey"]}
	ep := map[string]any{"type": "wireguard", "tag": "vpn", "private_key": fields["privatekey"], "peers": []any{peer}}
	if k := fields["presharedkey"]; k != "" {
		peer["pre_shared_key"] = k
	}
	if value := fields["persistentkeepalive"]; value != "" && value != "off" && value != "0" {
		if !dnsNumber(value, 65535) {
			return nil, "", bad
		}
		peer["persistent_keepalive_interval"], _ = strconv.Atoi(value)
	}
	if mtu := fields["mtu"]; mtu != "" {
		n, _ := strconv.Atoi(mtu)
		if n < 576 || !dnsNumber(mtu, 65535) {
			return nil, "", bad
		}
		ep["mtu"] = n
	}
	for _, k := range []string{"address", "allowedips"} {
		var list []string
		for value := range strings.SplitSeq(fields[k], ",") {
			value = strings.TrimSpace(value)
			prefix, err := netip.ParsePrefix(value)
			if ip, e := netip.ParseAddr(value); e == nil && ip.Zone() == "" {
				prefix, err = netip.PrefixFrom(ip, ip.BitLen()), nil
			}
			if err != nil || prefix.Addr().Is4In6() || len(list) >= 256 {
				return nil, "", bad
			}
			if k == "allowedips" {
				prefix = prefix.Masked()
			} else if !prefix.Addr().IsGlobalUnicast() {
				return nil, "", bad
			}
			list = append(list, prefix.String())
		}
		if k == "address" {
			ep[k] = list
		} else {
			peer["allowed_ips"] = list
		}
	}
	var dns string
	if fields["dns"] != "" {
		for value := range strings.SplitSeq(fields["dns"], ",") {
			addr, err := netip.ParseAddr(strings.TrimSpace(value))
			if err != nil || addr.Zone() != "" || !addr.IsGlobalUnicast() || addr.Is4In6() {
				return nil, "", errors.New("WireGuard DNS requires IP addresses")
			}
			if dns == "" {
				dns = addr.String()
			}
		}
	}
	return ep, dns, nil
}

func providerOpenConnect(raw string, c *client.Credentials) (map[string]any, error) {
	var cfg struct {
		Server, Flavor string
		NoUDP          bool   `json:"no_udp"`
		AuthGroup      string `json:"auth_group"`
		TLS            struct {
			Name string `json:"server_name"`
			CA   string `json:"certificate_authority"`
		}
	}
	if !providerJSON(raw, &cfg) || c == nil || !slices.Contains([]string{"", "anyconnect", "gp", "fortinet", "f5", "pulse", "nc"}, cfg.Flavor) ||
		len(cfg.AuthGroup) > 255 || strings.ContainsAny(cfg.AuthGroup, "\x00\r\n") {
		return nil, errors.New("invalid OpenConnect profile or missing credentials")
	}
	u, err := url.Parse(cfg.Server)
	if err != nil || u.Scheme != "https" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || strings.HasSuffix(u.Host, ":") ||
		!validPaqetTarget(net.JoinHostPort(u.Hostname(), "443")) || u.Port() != "" && !dnsNumber(u.Port(), 65535) || strings.ContainsAny(u.Path, "\x00\r\n\\") {
		return nil, errors.New("expected an HTTPS OpenConnect server without credentials or query")
	}
	ep := map[string]any{"type": "openconnect", "tag": "vpn", "server": u.String(), "flavor": cfg.Flavor, "auth_group": cfg.AuthGroup, "username": c.Username, "password": c.Password, "no_udp": cfg.NoUDP}
	settings := map[string]any{}
	if name := cfg.TLS.Name; name != "" {
		if !validPaqetTarget(net.JoinHostPort(name, "443")) {
			return nil, errors.New("invalid OpenConnect server name")
		}
		settings["server_name"] = name
	}
	if ca := cfg.TLS.CA; ca != "" {
		if !x509.NewCertPool().AppendCertsFromPEM([]byte(ca)) {
			return nil, errors.New("invalid OpenConnect CA")
		}
		settings["certificate_authority"] = ca
	}
	if len(settings) > 0 {
		ep["tls"] = settings
	}
	return ep, nil
}

// Reuse the panel's strict OpenVPN parser, with no filesystem resolver.
func providerOpenVPN(raw string, c *client.Credentials) (map[string]any, error) {
	cfg, hints, err := profile.Parse(strings.NewReader(raw), profile.Options{Credentials: c, AllowPasswordOnly: c != nil, AllowCompatHints: true})
	if err != nil {
		var diagnostic *profile.Diagnostic
		if errors.As(err, &diagnostic) {
			return nil, diagnostic
		}
		return nil, errors.New("invalid OpenVPN profile")
	}
	for _, h := range hints {
		switch h.Directive {
		case "script-security", "up", "down", "route-method", "setenv":
			return nil, errors.New("OpenVPN scripts and system hooks are not supported")
		}
	}
	if cfg.TLS == nil || len(cfg.TLS.CA) == 0 || len(cfg.Endpoints) == 0 || len(cfg.Endpoints) > 32 || len(cfg.EndpointControls) != 0 || len(cfg.TLS.CRL) != 0 || c != nil && (cfg.Credentials == nil || *cfg.Credentials != *c) {
		return nil, errors.New("unsupported OpenVPN profile, expected inline CA and client identity or auth-user-pass")
	}
	trust := map[string]any{"certificate": string(cfg.TLS.CA), "remote_certificate_tls": "server", "version_min": "1.2"}
	if cfg.TLS.MinVersion == tls.VersionTLS13 {
		trust["version_min"] = "1.3"
	}
	if cfg.TLS.MaxVersion == tls.VersionTLS12 {
		trust["version_max"] = "1.2"
	}
	if len(cfg.TLS.ServerFingerprints) != 0 {
		trust["peer_fingerprint"] = cfg.TLS.ServerFingerprints
	}
	if len(cfg.TLS.Certificate) > 0 {
		trust["client_certificate"] = string(cfg.TLS.Certificate)
		trust["client_key"] = string(cfg.TLS.PrivateKey)
	}
	if ctl := cfg.Control; ctl.Mode != client.ControlPlain {
		kind := map[client.ControlMode]string{client.ControlTLSAuth: "tls_auth", client.ControlTLSCrypt: "tls_crypt", client.ControlTLSCryptV2: "tls_crypt_v2"}[ctl.Mode]
		wrap := map[string]any{"type": kind, "key": string(ctl.Key)}
		if ctl.Direction == client.KeyDirection0 {
			wrap["direction"] = "server"
		}
		if ctl.Direction == client.KeyDirection1 {
			wrap["direction"] = "client"
		}
		trust["control_wrap"] = wrap
	}
	ep := map[string]any{"type": "openvpn-client", "tag": "vpn", "mode": "tls", "tls": trust, "allow_compression": "no"}
	if cfg.Credentials != nil {
		ep["username"], ep["password"] = cfg.Credentials.Username, cfg.Credentials.Password
	}
	if cfg.AuthDigest != "" {
		ep["auth"] = cfg.AuthDigest
	}
	if len(cfg.DataCiphers) != 0 {
		ep["data_ciphers"] = cfg.DataCiphers
	}
	if cfg.Endpoints[0].TunnelMTU != 0 {
		ep["mtu"] = cfg.Endpoints[0].TunnelMTU
	} else if cfg.TunnelMTU != 0 {
		ep["mtu"] = cfg.TunnelMTU
	}
	if cfg.ExplicitExitNotify || cfg.Endpoints[0].ExplicitExitNotify {
		ep["explicit_exit_notify"] = 1
	}
	if cfg.DisableTimedRekey {
		ep["renegotiate_disabled"] = true
	} else if cfg.RekeyInterval != 0 {
		ep["renegotiate_interval"] = cfg.RekeyInterval.String()
	}
	identity := cfg.Endpoints[0].VerifyX509Name
	if identity.Value != "" {
		trust["server_name"], trust["server_name_type"] = identity.Value, string(identity.Mode)
	}
	// "comp-lzo no" retains framing for uncompressed data. Keep actual
	// compression disabled even when the server pushes different settings.
	if cfg.Endpoints[0].UncompressedLZO {
		ep["compression_lzo"] = "no"
	}
	var servers []any
	for _, remote := range cfg.Endpoints {
		if remote.VerifyX509Name != identity || remote.LocalPort != 0 || remote.LocalAddress.IsValid() || remote.FixedAEAD != "" || remote.UncompressedLZO != cfg.Endpoints[0].UncompressedLZO || !validPaqetTarget(net.JoinHostPort(remote.Host, strconv.Itoa(int(remote.Port)))) {
			return nil, errors.New("unsupported OpenVPN remote or local bind")
		}
		servers = append(servers, map[string]any{"server": remote.Host, "server_port": int(remote.Port), "network": remote.Network})
	}
	if len(servers) == 1 {
		for k, v := range servers[0].(map[string]any) {
			ep[k] = v
		}
	} else {
		ep["servers"], ep["remote_random"] = servers, cfg.RemoteRandom
	}
	return ep, nil
}
