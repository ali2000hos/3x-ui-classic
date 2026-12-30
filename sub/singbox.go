package sub

import (
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"strconv"
	"strings"

	"github.com/google/uuid"
)

// GetSingBox uses the same authorized endpoints and quota header as a Mihomo export.
func (s *SubClashService) GetSingBox(subID, host string, p *subProfile) (string, string, error) {
	if p != nil && p.Warp == "warp-pro" {
		return "", "", errors.New("sing-box does not support WARP Pro noise")
	}
	if p != nil && (p.Strategy != "" && p.Strategy != "leastPing" || len(p.Weights) > 0) {
		return "", "", errors.New("sing-box supports manual selection and leastPing without weights")
	}
	native := subProfile{native: true}
	if p != nil {
		native = *p
		native.native = true
	}
	proxies, header, err := s.exportProxies(subID, host, &native)
	if err != nil {
		return "", "", err
	}
	cfg, err := singConfig(proxies, p)
	if err != nil {
		return "", "", err
	}
	b, err := json.MarshalIndent(cfg, "", "  ")
	return string(b), header, err
}

func singConfig(proxies []map[string]any, p *subProfile) (map[string]any, error) {
	var nodes, endpoints []map[string]any
	var choices []string
	var wgEntry string
	chain := p != nil && (p.Chain != "" || p.Warp == "wow")
	counts := exportCounts{}
	for _, proxy := range proxies {
		protocol, _ := proxy["type"].(string)
		if proxy["amnezia-wg-option"] != nil {
			protocol = "amneziawg"
		}
		idx := counts.next(protocol)
		node := singNode(proxy)
		if node == nil {
			reason := "unsupported sing-box transport, TLS or client fields"
			if protocol == "amneziawg" {
				reason = "sing-box cannot represent AmneziaWG options"
			}
			p.omit(protocol, idx, reason)
		} else if p != nil && p.Fragment != nil {
			tls, _ := node["tls"].(map[string]any)
			if tls == nil || protocol == "tuic" || protocol == "hysteria" || protocol == "hysteria2" || protocol == "naive" {
				p.omit(protocol, idx, "record fragmentation requires TLS over TCP")
				node = nil
			} else {
				tls["record_fragment"] = true
			}
		}
		via, _ := proxy["dialer-proxy"].(string)
		if node == nil {
			if chain && via == "" {
				return nil, errors.New("unsupported sing-box chain entry")
			}
			continue
		}
		name := proxy["name"].(string) // exportProxies assigns unique, non-reserved names.
		node["tag"] = name
		if via != "" {
			node["detour"] = via
		}
		if node["type"] == "wireguard" {
			endpoints = append(endpoints, node)
			if chain && via == "" {
				wgEntry = name
			}
		} else {
			nodes = append(nodes, node)
		}
		if !chain || via != "" {
			choices = append(choices, name)
		}
	}
	if len(choices) == 0 {
		return nil, errors.New("no compatible sing-box endpoints")
	}
	// sing-box 1.14.12 deadlocks resolving another endpoint at startup. Bind via a fixed selector.
	if wgEntry != "" && len(endpoints) > 1 {
		nodes = append(nodes, map[string]any{"type": "selector", "tag": "wg-entry", "outbounds": []string{wgEntry}})
		for _, ep := range endpoints {
			if ep["detour"] == wgEntry {
				ep["detour"] = "wg-entry"
			}
		}
	}
	if p != nil && p.Strategy == "leastPing" && len(choices) > 1 {
		group := map[string]any{"type": "urltest", "tag": "auto", "outbounds": choices}
		if probe := p.probe(); probe != nil {
			if probe.URL != "" {
				group["url"] = probe.URL
			}
			if probe.Interval > 0 {
				group["interval"] = fmt.Sprintf("%ds", probe.Interval)
				if probe.Interval > 1800 {
					group["idle_timeout"] = group["interval"]
				}
			}
			if probe.Timeout > 0 {
				p.omit("urltest", 1, "sing-box URLTest has no per-request timeout setting")
			}
		}
		nodes = append(nodes, group)
		choices = append([]string{"auto"}, choices...)
	}
	out := []map[string]any{{"type": "selector", "tag": "proxy", "outbounds": choices}, {"type": "direct", "tag": "direct"}}
	cfg := map[string]any{
		"log":       map[string]any{"level": "warn"},
		"inbounds":  []map[string]any{{"type": "mixed", "tag": "mixed-in", "listen": "127.0.0.1", "listen_port": 2080}},
		"outbounds": append(out, nodes...),
		"route":     map[string]any{"final": "proxy"},
	}
	if p != nil && p.Template != nil {
		if p.Template.LogLevel != "" {
			cfg["log"] = map[string]any{"level": p.Template.LogLevel}
		}
		t := p.Template
		listeners := cfg["inbounds"].([]map[string]any)
		if t.MixedPort > 0 {
			listeners[0]["listen_port"] = t.MixedPort
		}
		for _, item := range []struct {
			kind string
			port int
		}{{"http", t.HTTPPort}, {"socks", t.SOCKSPort}} {
			if item.port == 0 {
				continue
			}
			if listeners[0]["listen_port"] == item.port {
				return nil, errors.New("conflicting sing-box listener ports")
			}
			listeners = append(listeners, map[string]any{"type": item.kind, "tag": item.kind + "-in", "listen": "127.0.0.1", "listen_port": item.port})
		}
		if t.KeepAlive > 0 {
			for _, l := range listeners {
				l["tcp_keep_alive"] = fmt.Sprintf("%ds", t.KeepAlive)
			}
		}
		cfg["inbounds"] = listeners
	}
	if len(endpoints) > 0 {
		cfg["endpoints"] = endpoints
	}
	if err := applySingPolicy(cfg, p); err != nil {
		return nil, err
	}
	return cfg, nil
}

// Select client fields explicitly. A full certificate pin cannot be used as an SPKI pin.
func singNode(m map[string]any) map[string]any {
	server, _ := m["server"].(string)
	server = strings.Trim(server, "[]")
	port, _ := m["port"].(int)
	if server == "" || strings.ContainsAny(server, " \t\r\n/@?#") || port < 1 || port > 65535 || m["fingerprint"] != nil || m["name-cert-verify"] != nil || m["plugin"] != nil || m["encryption"] != nil {
		return nil
	}
	kind, _ := m["type"].(string)
	n := map[string]any{"type": kind, "server": server, "server_port": port}
	switch kind {
	case "wireguard":
		return singWireGuard(m, server, port)
	case "vless", "vmess", "tuic":
		id, _ := m["uuid"].(string)
		if uuid.Validate(id) != nil {
			return nil
		}
		n["uuid"] = id
		switch kind {
		case "vless":
			if flow, _ := m["flow"].(string); flow != "" {
				if flow != "xtls-rprx-vision" {
					return nil
				}
				n["flow"] = flow
			}
		case "vmess":
			n["security"] = m["cipher"]
			if m["cipher"] == "auto" && m["tls"] == true {
				n["security"] = "aes-128-gcm" // sing-box turns auto into zero over TLS, which Xray refuses
			}
		case "tuic":
			n["password"] = m["password"]
			n["udp_relay_mode"] = m["udp-relay-mode"]
			n["congestion_control"] = m["congestion-controller"]
		}
	case "ss":
		if m["tls"] == true || m["network"] != "tcp" || m["cipher"] == nil {
			return nil
		}
		n["type"], n["method"], n["password"] = "shadowsocks", m["cipher"], m["password"]
	case "socks5", "http", "naive":
		if kind == "socks5" {
			if m["tls"] == true {
				return nil
			}
			n["type"] = "socks"
		}
		if kind == "naive" && m["quic"] == true {
			n["quic"] = true
		}
		n["username"], n["password"] = m["username"], m["password"]
	case "snell":
		n["version"], n["psk"], n["userkey"] = m["version"], m["psk"], m["userkey"]
		if m["version"] == 4 {
			n["obfs_mode"] = m["obfs_mode"]
		} else {
			n["mode"] = m["mode"]
		}
		return n
	case "shadowtls":
		n["version"], n["password"] = 3, m["password"]
	case "hysteria":
		n["auth_str"], n["up_mbps"], n["down_mbps"] = m["auth-str"], importPort(m["up"]), importPort(m["down"])
		if n["up_mbps"].(int) <= 0 || n["down_mbps"].(int) <= 0 {
			return nil
		}
		if m["obfs"] != nil {
			n["obfs"] = m["obfs"]
		}
	case "trojan", "hysteria2", "anytls":
		n["password"] = m["password"]
		if m["obfs"] != nil {
			if kind != "hysteria2" || m["obfs"] != "salamander" && m["obfs"] != "gecko" || m["obfs-password"] == nil {
				return nil
			}
			opts := map[string]any{"type": m["obfs"], "password": m["obfs-password"]}
			if m["obfs"] == "gecko" {
				for _, k := range []string{"min_packet_size", "max_packet_size"} {
					if m[k] != nil {
						opts[k] = m[k]
					}
				}
			}
			n["obfs"] = opts
		}
	default:
		return nil
	}
	if kind != "vmess" && kind != "vless" && kind != "hysteria" {
		if password, _ := n["password"].(string); password == "" {
			return nil
		}
	}
	quic := kind == "hysteria" || kind == "hysteria2" || kind == "tuic"
	if m["tls"] == true || quic {
		tls := map[string]any{"enabled": true}
		if m["sni"] != nil {
			tls["server_name"] = m["sni"]
		} else if m["servername"] != nil {
			tls["server_name"] = m["servername"]
		}
		if m["alpn"] != nil {
			tls["alpn"] = m["alpn"]
		}
		if fp, _ := m["client-fingerprint"].(string); !quic && fp != "" {
			switch fp {
			case "chrome", "firefox", "edge", "safari", "360", "qq", "ios", "android", "random", "randomized":
			default:
				return nil
			}
			tls["utls"] = map[string]any{"enabled": true, "fingerprint": fp}
		}
		if r, ok := m["reality-opts"].(map[string]any); ok {
			pub, _ := r["public-key"].(string)
			key, err := base64.RawURLEncoding.DecodeString(pub)
			sid, _ := r["short-id"].(string)
			short, decodeErr := hex.DecodeString(sid)
			if err != nil || len(key) != 32 || decodeErr != nil || len(short) > 8 || tls["utls"] == nil {
				return nil
			}
			reality := map[string]any{"enabled": true, "public_key": r["public-key"]}
			if r["short-id"] != nil {
				reality["short_id"] = r["short-id"]
			}
			tls["reality"] = reality
		}
		if options, ok := m["ech-opts"].(map[string]any); ok {
			ech := map[string]any{"enabled": true}
			if raw, ok := options["config"].(string); ok {
				data, err := base64.StdEncoding.DecodeString(raw)
				if err != nil {
					return nil
				}
				ech["config"] = []string{string(pem.EncodeToMemory(&pem.Block{Type: "ECH CONFIGS", Bytes: data}))}
			} else {
				ech["query_server_name"] = options["query-server-name"]
				n["domain_resolver"] = "local"
			}
			tls["ech"] = ech
		}
		n["tls"] = tls
	}
	switch m["network"] {
	case nil, "", "tcp":
	case "ws":
		opts, _ := m["ws-opts"].(map[string]any)
		transport := map[string]any{"type": "ws"}
		path, _ := opts["path"].(string)
		// Xray takes ed=N out of the path and serves the rest; sing-box would request it literally.
		if u, err := url.Parse(path); err == nil && u.Query().Get("ed") != "" {
			q := u.Query()
			if ed, _ := strconv.ParseUint(q.Get("ed"), 10, 32); ed > 0 && opts["v2ray-http-upgrade"] != true {
				transport["max_early_data"], transport["early_data_header_name"] = ed, "Sec-WebSocket-Protocol"
			}
			q.Del("ed")
			u.RawQuery = q.Encode()
			path = u.String()
		}
		if path != "" {
			transport["path"] = path
		}
		if opts["v2ray-http-upgrade"] == true {
			transport["type"] = "httpupgrade"
			if h, ok := opts["headers"].(map[string]any); ok {
				transport["host"] = h["Host"]
			}
		} else if opts["headers"] != nil {
			transport["headers"] = opts["headers"]
		}
		n["transport"] = transport
	case "grpc":
		opts, _ := m["grpc-opts"].(map[string]any)
		service, _ := opts["grpc-service-name"].(string)
		n["transport"] = map[string]any{"type": "grpc", "service_name": service}
	default:
		return nil
	}
	return n
}

func singWireGuard(m map[string]any, server string, port int) map[string]any {
	if m["amnezia-wg-option"] != nil || m["dns"] != nil {
		return nil
	}
	for _, key := range []string{"private-key", "public-key", "pre-shared-key"} {
		if key == "pre-shared-key" && m[key] == nil {
			continue
		}
		v, _ := m[key].(string)
		if !validWireKey(v) {
			return nil
		}
	}
	var addresses []string
	for _, key := range []string{"ip", "ipv6"} {
		if v, _ := m[key].(string); v != "" {
			ip, err := netip.ParseAddr(v)
			if err != nil {
				return nil
			}
			addresses = append(addresses, fmt.Sprintf("%s/%d", ip, ip.BitLen()))
		}
	}
	if len(addresses) == 0 {
		return nil
	}
	peer := map[string]any{"address": server, "port": port, "public_key": m["public-key"], "allowed_ips": m["allowed-ips"]}
	if m["pre-shared-key"] != nil {
		peer["pre_shared_key"] = m["pre-shared-key"]
	}
	if m["persistent-keepalive"] != nil {
		peer["persistent_keepalive_interval"] = m["persistent-keepalive"]
	}
	if m["reserved"] != nil {
		peer["reserved"] = m["reserved"]
	}
	ep := map[string]any{"type": "wireguard", "address": addresses, "private_key": m["private-key"], "peers": []map[string]any{peer}}
	if m["mtu"] != nil {
		ep["mtu"] = m["mtu"]
	}
	return ep
}
