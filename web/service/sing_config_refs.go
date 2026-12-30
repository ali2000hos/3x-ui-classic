package service

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"
)

// ValidateSingOutbounds checks an imported group without opening local files.
func ValidateSingOutbounds(rows []any) error {
	if len(rows) == 0 {
		return errors.New("empty sing-box import")
	}
	return checkSingConfig(map[string]any{"outbounds": rows}, "")
}

// References belong to one engine instance. Keep the official 'check' as the
// final schema validator, including options that depend on the selected build.
func checkSingConfig(cfg map[string]any, username string) error {
	for key := range cfg {
		switch key {
		case "inbounds", "outbounds", "endpoints", "services", "dns", "route", "http_clients", "certificate_providers":
		default:
			return errors.New("sing-box accepts only inbounds, outbounds, endpoints, services, dns, route, http_clients and certificate_providers")
		}
	}
	type node struct {
		section, tag, path string
		data               map[string]any
	}
	var nodes []node
	kind := map[string]string{}
	types := map[string]string{}
	resolved := false
	edges := map[string][]string{}
	for _, section := range []string{"inbounds", "outbounds", "endpoints", "services", "dns", "route", "http_clients", "certificate_providers"} {
		raw := cfg[section]
		if raw == nil {
			continue
		}
		if section == "dns" || section == "route" {
			obj, ok := raw.(map[string]any)
			if !ok {
				return fmt.Errorf("%s must be an object", section)
			}
			field := "servers"
			if section == "route" {
				field = "rule_set"
			}
			raw = obj[field]
			obj = maps.Clone(obj)
			delete(obj, field)
			nodes = append(nodes, node{section, "", section, obj})
			if raw == nil {
				continue
			}

		}
		list, ok := raw.([]any)
		if !ok || len(list) > 512 {
			return fmt.Errorf("invalid %s list", section)
		}
		for index, v := range list {
			obj, _ := v.(map[string]any)
			tag, _ := obj["tag"].(string)
			typ, _ := obj["type"].(string)
			path := fmt.Sprintf("%s[%d]", section, index)
			if tag == "" || strings.TrimSpace(tag) != tag || strings.ContainsAny(tag, "\r\n\x00") || len(tag) > 255 || kind[tag] != "" {
				return fmt.Errorf("%s requires a unique tag", path)
			}
			kind[tag] = section
			types[tag] = typ
			var allowed []string
			switch section {
			case "outbounds":
				allowed = []string{"direct", "block", "bridge", "tor", "selector", "urltest", "socks", "http", "shadowsocks", "snell", "vmess", "trojan", "naive", "ssh", "shadowtls", "vless", "anytls", "hysteria", "hysteria2", "tuic"}
			case "endpoints":
				allowed = []string{"wireguard", "openconnect", "openvpn-client", "tailscale"}
			case "services":
				allowed = []string{"derp", "hysteria-realm", "resolved"}
				if typ == "resolved" {
					if resolved {
						return errors.New("only one resolved service is supported")
					}
					resolved = true
				}
			case "certificate_providers":
				allowed = []string{"acme", "cloudflare-origin-ca"}
			case "http_clients":
				if obj["engine"] != nil && obj["engine"] != "go" {
					return fmt.Errorf("%s requires the Go HTTP engine on Linux", path)
				}
			case "route":
				allowed = []string{"inline", "remote"}
			case "dns":
				allowed = []string{"resolved", "udp", "tcp", "tls", "https", "quic", "h3", "local", "hosts", "mdns", "dhcp", "fakeip", "tailscale", "openconnect", "openvpn"}
			}
			if allowed != nil && !slices.Contains(allowed, typ) {
				return fmt.Errorf("unsupported type in %s", path)
			}
			if section == "outbounds" {
				if (typ == "tor" || typ == "bridge") && cfg["inbounds"] == nil {
					return fmt.Errorf("%s requires local operator configuration", path)
				}
				if err := checkSingOutbound(obj); err != nil {
					return fmt.Errorf("%s: %w", path, err)
				}
			}
			if section == "dns" && typ == "resolved" && obj["service"] == nil {
				return fmt.Errorf("%s needs a resolved service tag", path)
			}
			nodes = append(nodes, node{section, tag, path, obj})
		}
	}
	for _, n := range nodes {
		var visit func(any, string, int) error
		visit = func(value any, path string, depth int) error {
			if depth > 40 {
				return errors.New("sing-box nesting exceeds 40 levels")
			}
			switch obj := value.(type) {
			case []any:
				for i, item := range obj {
					if err := visit(item, path+"["+strconv.Itoa(i)+"]", depth+1); err != nil {
						return err
					}
				}
			case map[string]any:
				for key, v := range obj {
					if key != strings.ToLower(key) {
						return fmt.Errorf("%s requires lower-case option names", path)
					}
					// Only the primary server certificate pair can come from the host.
					serverTLS := (n.section == "inbounds" || n.section == "services") && path == n.path+".tls"
					if (strings.HasSuffix(key, "_path") || strings.HasSuffix(key, "_file") || strings.HasSuffix(key, "_directory")) && key != "process_path" && key != "tcp_multi_path" && !(serverTLS && (key == "certificate_path" || key == "key_path")) {
						return fmt.Errorf("%s includes an unmanaged file path", path)
					}
					switch key {
					case "headers", "extra_headers", "handshake_for_server_name", "fallback_for_alpn", "predefined":
						// Hostnames and HTTP headers are data, not option keys.
						if dict, ok := v.(map[string]any); ok {
							for _, item := range dict {
								if err := visit(item, path+"."+key, depth+1); err != nil {
									return err
								}
							}
							continue
						}
					case "path":
						if obj["type"] == "hosts" || n.section == "route" || !slices.Contains([]any{"http", "ws", "httpupgrade", "https", "h3"}, obj["type"]) {
							return fmt.Errorf("%s contains an unmanaged path", path)
						}
					case "auto_route", "auto_redirect", "set_system_proxy", "system", "system_interface", "advertise_exit_node", "accept_routes", "reuse_addr", "managed":
						if v != false {
							return fmt.Errorf("%s.%s may change host networking or service ownership", path, key)
						}
					case "platform", "netns", "plugin", "plugin_opts", "csd", "hip", "tncc", "fortinet_host_check", "advertise_routes", "exit_node", "ssh_server", "dhcp_lease_files", "acme", "masquerade", "geoip", "geosite", "interface_name":
						return fmt.Errorf("%s.%s is unavailable in managed mode", path, key)
					case "realm":
						if obj["type"] != "hysteria2" {
							return fmt.Errorf("%s.realm requires Hysteria2", path)
						}
						if err := checkSingRealm(v); err != nil {
							return err
						}
					case "tls":
						if depth == 0 && (n.section == "inbounds" || n.section == "services") {
							tlsOpts, _ := v.(map[string]any)
							if err := checkSingCertificate(tlsOpts); err != nil {
								return err
							}
						}
					}
					target := ""
					switch key {
					case "service":
						if n.section == "dns" && obj["type"] == "resolved" {
							target = "services"
						}
					case "default_http_client", "http_client":
						if _, ok := v.(string); ok {
							target = "http_clients"
						}
					case "certificate_provider":
						if !serverTLS {
							return errors.New("certificate providers are limited to server TLS")
						}
						target = "certificate_providers"
					case "final":
						target = "outbounds"
						if n.section == "dns" {
							target = "dns"
						}
					case "outbound", "outbounds", "download_detour":
						target = "outbounds"
					case "default":
						if obj["type"] == "selector" {
							target = "outbounds"
						}
					case "detour":
						if depth == 0 && (n.section == "inbounds" || n.section == "services") {
							return errors.New("listener detour cannot bypass managed users")
						}
						target = "outbounds"
					case "rule_set", "route_address_set", "route_exclude_address_set":
						target = "route"
					case "auth_user":
						target = "clients"
					case "inbound":
						target = "inbounds"
					case "endpoint", "verify_client_endpoint":
						target = "endpoints"
					case "domain_resolver", "default_domain_resolver", "stun_domain_resolver":
						if _, ok := v.(string); ok {
							target = "dns"
						}
					case "server":
						if strings.HasSuffix(path, ".domain_resolver") || strings.HasSuffix(path, ".default_domain_resolver") || strings.HasSuffix(path, ".stun_domain_resolver") || strings.Contains(path, ".rules[") {
							target = "dns"
						}
					}
					if target != "" {
						refs, ok := v.([]any)
						if !ok {
							refs = []any{v}
						}
						for _, ref := range refs {
							name, _ := ref.(string)
							if target == "clients" {
								if name == "" || username != name {
									return fmt.Errorf("%s.auth_user refers to a different or removed client", path)
								}
								continue
							}
							if kind[name] != target && !(target == "outbounds" && kind[name] == "endpoints") {
								return fmt.Errorf("%s.%s refers to a missing %s tag", path, key, target)
							}
							if target == "services" && types[name] != "resolved" {
								return fmt.Errorf("%s.service must reference resolved", path)
							}
							if target == "endpoints" {
								expected := "tailscale"
								if n.section == "dns" {
									expected, _ = obj["type"].(string)
									if expected == "openvpn" {
										expected = "openvpn-client"
									}
								}
								if types[name] != expected {
									return fmt.Errorf("%s.%s requires a matching endpoint type", path, key)
								}
							}
							if n.tag != "" {
								edges[n.tag] = append(edges[n.tag], name)
							}
						}
					}
					if err := visit(v, path+"."+key, depth+1); err != nil {
						return err
					}
				}
			}
			return nil
		}
		if err := visit(n.data, n.path, 0); err != nil {
			return err
		}
		// Private state stays under Core Manager's per-instance working directory.
		if n.section == "services" {
			if err := checkSingService(n.data); err != nil {
				return fmt.Errorf("%s: %w", n.path, err)
			}
			if n.data["type"] == "derp" {
				n.data["config_path"] = fmt.Sprintf("derp-%x.json", sha256.Sum256([]byte(n.tag)))
			}
		}
		if n.section == "certificate_providers" {
			n.data["data_directory"] = fmt.Sprintf("provider-%x", sha256.Sum256([]byte(n.tag)))
		}
		if n.section == "endpoints" && n.data["type"] == "tailscale" {
			n.data["state_directory"] = fmt.Sprintf("tailscale-%x", sha256.Sum256([]byte(n.tag)))
		}
	}
	visiting := map[string]bool{}
	var validate func(string) bool
	validate = func(tag string) bool {
		if visiting[tag] {
			return false
		}
		visiting[tag] = true
		for _, next := range edges[tag] {
			if !validate(next) {
				return false
			}
		}
		delete(edges, tag)
		delete(visiting, tag)
		return true
	}
	for _, n := range nodes {
		if !validate(n.tag) {
			return fmt.Errorf("sing-box dependency cycle via %s", n.path)
		}
	}
	return nil
}
