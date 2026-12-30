package service

import (
	"crypto/tls"

	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"github.com/google/uuid"
	"github.com/mhsanaei/3x-ui/v2/coremgr"
	"github.com/mhsanaei/3x-ui/v2/database/model"
)

type singSettings struct {
	Clients []model.Client `json:"clients"`
	APIPort int            `json:"apiPort"`
	Config  map[string]any `json:"config"`
}

func parseSingSettings(raw string) (singSettings, map[string]any, string, error) {
	var s singSettings
	if len(raw) > 2<<20 || json.Unmarshal([]byte(raw), &s) != nil || s.Config == nil {
		return s, nil, "", errors.New("invalid sing-box settings")
	}
	rows, _ := s.Config["inbounds"].([]any)
	if len(rows) != 1 {
		return s, nil, "", errors.New("sing-box needs exactly one inbound")
	}
	in, _ := rows[0].(map[string]any)
	typ, _ := in["type"].(string)
	switch typ {
	case "direct", "tun", "tproxy", "redirect", "cloudflared", "mixed", "socks", "http", "naive", "vless", "vmess", "shadowsocks", "snell", "shadowtls", "anytls", "tuic", "trojan", "hysteria", "hysteria2":
	default:
		return s, nil, "", errors.New("unsupported sing-box inbound type")
	}
	return s, in, typ, nil
}

func singUnaccounted(typ string) bool {
	return typ == "direct" || typ == "tun" || typ == "tproxy" || typ == "redirect" || typ == "cloudflared"
}

func ValidateSingUsers(settings string) error {
	s, in, typ, err := parseSingSettings(settings)
	if err != nil {
		return err
	}
	return setSingUsers(in, typ, s.Clients)
}

func setSingUsers(in map[string]any, typ string, clients []model.Client) error {
	delete(in, "users")
	if singUnaccounted(typ) {
		if len(clients) != 0 {
			return errors.New("this sing-box inbound has no panel authentication")
		}
		return nil
	}
	if len(clients) != 1 {
		return errors.New("sing-box requires one client per authenticated inbound")
	}
	c := clients[0]
	if c.Email == "" || strings.TrimSpace(c.Email) != c.Email || strings.ContainsAny(c.Email, "\r\n\x00") || len(c.Email) > 255 || c.Reverse != nil {
		return errors.New("invalid sing-box client name or reverse mode")
	}
	password := c.Password
	if (typ == "hysteria" || typ == "hysteria2") && password == "" {
		password = c.Auth
	}
	if typ != "vmess" && typ != "vless" && (len(password) < 12 || len(password) > 255 || strings.ContainsAny(password, "\r\n\x00")) {
		return errors.New("sing-box password must be 12 to 255 bytes")
	}
	user := map[string]any{"name": c.Email}
	switch typ {
	case "mixed", "socks", "http", "naive":
		user = map[string]any{"username": c.Email, "password": password}
	case "vmess", "vless", "tuic":
		id, err := uuid.Parse(c.ID)
		if err != nil || id == uuid.Nil || id.String() != strings.ToLower(c.ID) {
			return errors.New("sing-box needs a valid client UUID")
		}
		user["uuid"] = id.String()
		if typ == "tuic" {
			user["password"] = password
		}
		if typ == "vless" && c.Flow != "" {
			user["flow"] = c.Flow
		}
	case "snell":
		psk, _ := in["psk"].(string)
		if len(psk) < 12 || len(psk) > 255 || in["version"] != float64(5) && in["version"] != float64(6) {
			return errors.New("Snell requires version 5 or 6 and a 12 to 255 byte PSK")
		}
		user["userkey"] = password
	case "hysteria":
		user["auth_str"] = password
	case "shadowtls":
		if in["version"] != float64(3) || in["password"] != nil {
			return errors.New("managed ShadowTLS requires version 3 and per-user credentials")
		}
		user["password"] = password
	case "shadowsocks":
		method, _ := in["method"].(string)
		switch method {
		case "2022-blake3-aes-128-gcm", "2022-blake3-aes-256-gcm":
			size := 16
			if strings.Contains(method, "256") {
				size = 32
			}
			server, _ := in["password"].(string)
			for _, key := range []string{server, password} {
				b, err := base64.StdEncoding.DecodeString(key)
				if err != nil || len(b) != size {
					return fmt.Errorf("Shadowsocks 2022 requires base64 keys of %d decoded bytes", size)
				}
			}
		case "aes-128-gcm", "aes-192-gcm", "aes-256-gcm", "chacha20-ietf-poly1305", "xchacha20-ietf-poly1305":
			delete(in, "password")
		default:
			return errors.New("unsupported managed Shadowsocks method")
		}
		if in["destinations"] != nil || in["managed"] == true {
			return errors.New("Shadowsocks users are managed by the panel")
		}
		user["password"] = password
	default:
		user["password"] = password
	}
	in["users"] = []any{user}
	return nil
}

// Extra listeners are reserved alongside the main inbound and its private API.
func SingExtraPorts(settings string) (string, error) {
	s, _, typ, err := parseSingSettings(settings)
	if err != nil {
		return "", err
	}
	return s.ports(typ)
}
func (s singSettings) ports(typ string) (string, error) {
	var ports []string
	add := func(v any) error {
		f, ok := v.(float64)
		n := int(f)
		if !ok || f != float64(n) || n <= 0 || n > 65535 || n == s.APIPort || slices.Contains(ports, strconv.Itoa(n)) {
			return errors.New("invalid or duplicate sing-box listener port")
		}
		ports = append(ports, strconv.Itoa(n))
		return nil
	}
	providers, _ := s.Config["certificate_providers"].([]any)
	for _, item := range providers {
		p, _ := item.(map[string]any)
		if p["type"] != "acme" {
			continue
		}
		if dns, ok := p["dns01_challenge"].(map[string]any); ok {
			if provider, _ := dns["provider"].(string); provider == "" {
				return "", errors.New("ACME DNS challenge needs a provider")
			}
			continue
		}
		if p["disable_http_challenge"] == true && p["disable_tls_alpn_challenge"] == true {
			return "", errors.New("ACME requires an enabled challenge")
		}
		for _, ch := range []struct {
			disable, alt string
			port         float64
		}{
			{"disable_http_challenge", "alternative_http_port", 80},
			{"disable_tls_alpn_challenge", "alternative_tls_port", 443},
		} {
			if p[ch.disable] == true {
				continue
			}
			v := p[ch.alt]
			if v == nil || v == float64(0) {
				v = ch.port
			}
			if err := add(v); err != nil {
				return "", err
			}
		}
	}
	for _, section := range []string{"services", "endpoints"} {
		rows, _ := s.Config[section].([]any)
		for _, row := range rows {
			obj, _ := row.(map[string]any)
			if section == "services" && obj["type"] == "ssm-api" {
				return "", errors.New("Shadowsocks Management API changes users outside panel accounting, use the panel API")
			}
			if !singUnaccounted(typ) && (section == "services" || obj["type"] == "tailscale" || obj["listen_port"] != nil) {
				return "", errors.New("additional listeners require an unaccounted sing-box inbound")
			}
			for _, key := range []string{"listen_port", "relay_server_port", "dtls_local_port"} {
				if obj[key] != nil || key == "listen_port" && section == "services" {
					if err := add(obj[key]); err != nil {
						return "", err
					}
				}
			}
			if stun := obj["stun"]; stun != nil {
				if nested, ok := stun.(map[string]any); ok {
					stun = nested["listen_port"]
				}
				if err := add(stun); err != nil {
					return "", err
				}
			}
		}
	}
	return strings.Join(ports, ","), nil
}

func SingConfig(in *model.Inbound, active []model.Client, secret string) (string, error) {
	return singConfig(in, active, secret, inboundVPNPort)
}

func singConfig(in *model.Inbound, active []model.Client, secret string, vpnPort func(string) int) (string, error) {
	if in == nil {
		return "", errors.New("missing sing-box inbound")
	}
	s, listener, typ, err := parseSingSettings(in.Settings)
	if err != nil {
		return "", err
	}
	if s.APIPort < 1024 || s.APIPort > 65535 || s.APIPort == in.Port || in.Port < 1 || in.Port > 65535 || secret == "" {
		return "", errors.New("invalid sing-box listener or private API")
	}
	if err = setSingUsers(listener, typ, active); err != nil {
		return "", err
	}
	extra, err := s.ports(typ)
	if err != nil {
		return "", err
	}
	if slices.Contains(strings.Split(extra, ","), strconv.Itoa(in.Port)) {
		return "", errors.New("duplicate sing-box listener port")
	}
	listen := strings.Trim(in.Listen, "[]")
	if listen == "" {
		listen = "0.0.0.0"
	}
	ip := net.ParseIP(listen)
	if ip == nil || (typ == "tproxy" || typ == "redirect" || typ == "direct") && !ip.IsLoopback() {
		return "", errors.New("invalid listen IP or non-local Direct/transparent inbound")
	}
	if typ == "direct" {
		address, _ := listener["override_address"].(string)
		port, _ := listener["override_port"].(float64)
		if strings.TrimSpace(address) == "" || strings.ContainsAny(address, " /\\\r\n\t") || port < 1 || port > 65535 || port != float64(int(port)) || net.ParseIP(address).IsLoopback() && (int(port) == in.Port || int(port) == s.APIPort) {
			return "", errors.New("Direct requires a fixed destination address and port distinct from its local listeners")
		}
	}
	// Obfuscated Hysteria 1 stalled on larger replies with automatic QUIC packet sizing.
	if obfs, _ := listener["obfs"].(string); typ == "hysteria" && obfs != "" && listener["initial_packet_size"] == nil && listener["disable_path_mtu_discovery"] == nil && listener["disable_mtu_discovery"] == nil {
		listener["initial_packet_size"] = 1200
		listener["disable_path_mtu_discovery"] = true
	}
	listener["tag"] = in.Tag
	delete(listener, "listen")
	delete(listener, "listen_port")
	switch typ {
	case "tun":
		listener["dns_mode"] = "disabled"
	case "cloudflared":
		if token, _ := listener["token"].(string); token == "" {
			return "", errors.New("Cloudflared needs a tunnel token")
		}
	default:
		listener["listen"] = ip.String()
		listener["listen_port"] = in.Port
	}
	username := ""
	if len(active) == 1 {
		username = active[0].Email
	}
	if in.VPNProfile != "" {
		if err = injectSingVPN(s.Config, in.Tag, vpnPort(in.VPNProfile), coremgr.VPNRouteUDP(in.VPNProfile)); err != nil {
			return "", err
		}
	}
	if err = checkSingConfig(s.Config, username); err != nil {
		return "", err
	}
	if !singUnaccounted(typ) {
		if err = guardSingPrivate(s.Config, in.Tag, in.VPNProfile != ""); err != nil {
			return "", err
		}
	}
	s.Config["log"] = map[string]any{"disabled": true}
	s.Config["experimental"] = map[string]any{"clash_api": map[string]any{"external_controller": "127.0.0.1:" + strconv.Itoa(s.APIPort), "secret": secret}}
	data, err := json.Marshal(s.Config)
	return string(data), err
}

// guardSingPrivate keeps subscribers away from loopback, private, link-local and
// metadata addresses. An own route rule on ip_is_private leaves that to the admin.
func guardSingPrivate(cfg map[string]any, tag string, vpn bool) error {
	route, _ := cfg["route"].(map[string]any)
	if route == nil {
		route = map[string]any{}
		cfg["route"] = route
	}
	rules, ok := route["rules"].([]any)
	if !ok && route["rules"] != nil {
		return errors.New("invalid sing-box rules")
	}
	if singPrivateRule(rules) {
		return nil
	}
	// sing-box does not count these as private: 100.64.0.0/10 and 192.0.0.0/24 hold some metadata services, 198.18.0.0/15 is for labs.
	deny := map[string]any{"inbound": tag, "ip_is_private": true, "ip_cidr": []string{"100.64.0.0/10", "192.0.0.0/24", "198.18.0.0/15"}, "action": "reject"}
	guarded := []any{deny}
	if vpn {
		// Names stay unresolved, so that only the VPN looks them up.
		route["rules"] = append(guarded, rules...)
		return nil
	}
	// Resolve only what this server would dial itself: a chained proxy or Tor keeps receiving names.
	resolve := func(match map[string]any, resolver any) {
		match["action"] = "resolve"
		if options, ok := resolver.(map[string]any); ok {
			maps.Copy(match, options)
		} else if resolver != nil {
			match["server"] = resolver
		}
		guarded = append(guarded, match, deny)
	}
	for _, v := range rules {
		rule, _ := v.(map[string]any)
		out, _ := rule["outbound"].(string)
		if action := rule["action"]; out != "" && (action == nil || action == "route" || action == "bypass") {
			if resolver, local := singLocalOutbound(cfg, out); local {
				if rule["override_address"] == nil {
					match := maps.Clone(rule)
					for _, key := range []string{"outbound", "override_port", "network_strategy", "fallback_delay", "udp_disable_domain_unmapping", "udp_connect", "udp_timeout", "tls_fragment", "tls_fragment_fallback_delay", "tls_record_fragment", "tls_spoof", "tls_spoof_method"} {
						delete(match, key)
					}
					resolve(match, resolver)
				}
				// Rules see only the first packet of a UDP association, so pin the rest to that destination.
				rule["udp_connect"] = true
			}
		}
		guarded = append(guarded, v)
	}
	final, _ := route["final"].(string)
	if resolver, local := singLocalOutbound(cfg, final); local {
		resolve(map[string]any{"inbound": tag}, resolver)
		guarded = append(guarded, map[string]any{"inbound": tag, "network": "udp", "action": "route-options", "udp_connect": true})
	}
	route["rules"] = guarded
	return nil
}

func singPrivateRule(rules []any) bool {
	return slices.ContainsFunc(rules, func(v any) bool {
		rule, _ := v.(map[string]any)
		nested, _ := rule["rules"].([]any)
		return rule["ip_is_private"] != nil || singPrivateRule(nested)
	})
}

// singLocalOutbound reports whether this server can dial the destination itself
// and the DNS resolver it would use. The empty tag is the default outbound.
func singLocalOutbound(cfg map[string]any, tag string) (any, bool) {
	route, _ := cfg["route"].(map[string]any)
	list, _ := cfg["outbounds"].([]any)
	if tag == "" && len(list) == 0 {
		return route["default_domain_resolver"], true
	}
	for i, v := range list {
		out, _ := v.(map[string]any)
		if out["tag"] != tag && (tag != "" || i > 0) {
			continue
		}
		switch out["type"] {
		case "direct", "bridge":
			if out["domain_resolver"] != nil {
				return out["domain_resolver"], true
			}
			return route["default_domain_resolver"], true
		case "selector", "urltest":
			members, _ := out["outbounds"].([]any)
			for _, member := range members {
				name, _ := member.(string)
				if resolver, local := singLocalOutbound(cfg, name); local {
					return resolver, true
				}
			}
		}
		return nil, false
	}
	return nil, true // endpoints look names up through the DNS rules
}

func checkSingCertificate(t map[string]any) error {
	reality, _ := t["reality"].(map[string]any)
	if t["certificate_provider"] != nil {
		if tag, _ := t["certificate_provider"].(string); tag == "" || t["enabled"] != true || reality["enabled"] == true || t["certificate_path"] != nil || t["key_path"] != nil || t["certificate"] != nil || t["key"] != nil {
			return errors.New("use a named certificate provider on enabled TLS without other credentials")
		}
		return nil
	}
	if t["enabled"] != true || reality["enabled"] == true {
		if t["certificate_path"] != nil || t["key_path"] != nil {
			return errors.New("certificate files require active TLS termination")
		}
		return nil
	}
	cert, _ := t["certificate_path"].(string)
	key, _ := t["key_path"].(string)
	var pair tls.Certificate
	var err error
	if cert != "" || key != "" {
		for _, file := range []string{cert, key} {
			if !filepath.IsAbs(file) || strings.Contains(file, "$") || !slices.Contains([]string{".crt", ".key", ".pem", ".cer"}, strings.ToLower(filepath.Ext(file))) {
				return errors.New("use absolute TLS certificate and key paths with PEM, CRT, CER or KEY extensions")
			}
			st, e := os.Stat(file)
			if e != nil || !st.Mode().IsRegular() || st.Size() > 2<<20 {
				return errors.New("unavailable sing-box certificate or key file")
			}
		}
		if t["certificate"] != nil || t["key"] != nil {
			return errors.New("choose inline or file TLS credentials")
		}
		pair, err = tls.LoadX509KeyPair(cert, key)
	} else {
		pem := func(v any) []byte {
			if list, ok := v.([]any); ok {
				var lines []string
				for _, line := range list {
					if text, ok := line.(string); ok {
						lines = append(lines, text)
					}
				}
				return []byte(strings.Join(lines, "\n"))
			}
			text, _ := v.(string)
			return []byte(text)
		}
		pair, err = tls.X509KeyPair(pem(t["certificate"]), pem(t["key"]))
	}
	if err != nil {
		return errors.New("invalid sing-box certificate or private key")
	}
	name, _ := t["server_name"].(string)
	_, err = validLeaf(pair, name)
	return err
}
