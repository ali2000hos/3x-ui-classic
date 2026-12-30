package sub

import (
	"crypto/ecdh"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"encoding/pem"
	"strings"

	"github.com/mhsanaei/3x-ui/v2/database/model"
	"github.com/mhsanaei/3x-ui/v2/web/service"
)

func firstString(value any) string {
	if list, ok := value.([]string); ok && len(list) > 0 {
		return list[0]
	}
	if list, ok := value.([]any); ok && len(list) > 0 {
		value = list[0]
	}
	text, _ := value.(string)
	return text
}

// KEY PEM pairs each private key with its public config. Never read key_path or
// serialize the private half. Validate the public list using the panel parser.
func singClientECH(raw any) string {
	key := firstString(raw)
	if lines, ok := raw.([]any); ok {
		var parts []string
		for _, v := range lines {
			parts = append(parts, firstString(v))
		}
		key = strings.Join(parts, "\n")
	}
	block, _ := pem.Decode([]byte(key))
	if block == nil || block.Type != "ECH KEYS" {
		return ""
	}
	var list []byte
	for b := block.Bytes; len(b) > 0; {
		for i := 0; i < 2; i++ {
			if len(b) < 2 {
				return ""
			}
			size := int(binary.BigEndian.Uint16(b))
			if size == 0 || size > len(b)-2 {
				return ""
			}
			if i == 1 {
				list = append(list, b[2:size+2]...)
			}
			b = b[size+2:]
		}
	}
	if len(list) == 0 || len(list) > 65535 {
		return ""
	}
	value := base64.StdEncoding.EncodeToString(append(binary.BigEndian.AppendUint16(nil, uint16(len(list))), list...))
	if !service.ValidClientECH(value, "") {
		return ""
	}
	return value
}

// Only project public transport fields. Server keys, policies and other outbounds
// must never be copied into an export, even for the matching subscriber.
func singPublic(in *model.Inbound, c model.Client) (*model.Inbound, map[string]any) {
	var cfg struct {
		Config struct {
			Inbounds []struct {
				Type, Method, Password, PSK, Mode string
				Version                           int
				ObfsMode                          string `json:"obfs_mode"`
				CongestionControl                 string `json:"congestion_control"`
				Up                                int    `json:"up_mbps"`
				Down                              int    `json:"down_mbps"`
				Handshake                         struct{ Server string }
				Network                           any
				TLS                               struct {
					Enabled    bool
					ServerName string `json:"server_name"`
					ALPN       []string
					Reality    struct {
						Enabled   bool
						Private   string `json:"private_key"`
						Short     any    `json:"short_id"`
						Handshake struct{ Server string }
					}
					ECH struct {
						Enabled bool
						Key     any
					}
				}
				Transport struct {
					Type, Path string
					Service    string `json:"service_name"`
					Headers    map[string]any
				}
				Obfs any
			}
		}
	}
	if json.Unmarshal([]byte(in.Settings), &cfg) != nil || len(cfg.Config.Inbounds) != 1 {
		return nil, nil
	}
	l := cfg.Config.Inbounds[0]
	var ech string
	if l.TLS.ECH.Enabled {
		ech = singClientECH(l.TLS.ECH.Key)
		if ech == "" || !l.TLS.Enabled || l.TLS.Reality.Enabled {
			return nil, nil
		}
	}
	if l.Obfs != nil && l.Type != "hysteria" && l.Type != "hysteria2" {
		return nil, nil
	}
	stream := map[string]any{"network": "tcp", "security": "none", "tcpSettings": map[string]any{}}
	if r := l.TLS.Reality; r.Enabled {
		if !l.TLS.Enabled || l.Type != "vless" && l.Type != "trojan" {
			return nil, nil
		}
		secret, err := base64.RawURLEncoding.DecodeString(r.Private)
		if err != nil {
			return nil, nil
		}
		key, err := ecdh.X25519().NewPrivateKey(secret)
		if err != nil {
			return nil, nil
		}
		sni := l.TLS.ServerName
		if sni == "" {
			sni = r.Handshake.Server
		}
		if sni == "" {
			return nil, nil
		}
		stream["security"] = "reality"
		stream["realitySettings"] = map[string]any{"serverNames": []string{sni}, "shortIds": []string{firstString(r.Short)}, "settings": map[string]any{"publicKey": base64.RawURLEncoding.EncodeToString(key.PublicKey().Bytes()), "fingerprint": "chrome"}}
	} else if l.TLS.Enabled {
		stream["security"] = "tls"
		stream["tlsSettings"] = map[string]any{"serverName": l.TLS.ServerName, "alpn": l.TLS.ALPN, "settings": map[string]any{"serverName": l.TLS.ServerName, "echConfigList": ech}}
	}
	switch l.Transport.Type {
	case "":
	case "ws":
		stream["network"] = "ws"
		host, _ := l.Transport.Headers["Host"].(string)
		stream["wsSettings"] = map[string]any{"path": l.Transport.Path, "host": host, "headers": map[string]any{"Host": host}}
	case "grpc":
		stream["network"] = "grpc"
		stream["grpcSettings"] = map[string]any{"serviceName": l.Transport.Service, "multiMode": false}
	default:
		return nil, nil
	}
	settings := map[string]any{"clients": []model.Client{c}}
	switch l.Type {
	case "vmess", "trojan":
	case "vless":
		settings["encryption"] = "none"
		settings["decryption"] = "none"
	case "shadowsocks":
		settings["method"] = l.Method
		if strings.HasPrefix(l.Method, "2022-") {
			settings["password"] = l.Password
		}
	case "mixed", "http", "socks", "naive", "snell", "shadowtls", "hysteria", "anytls", "tuic", "hysteria2":
		if l.Transport.Type != "" {
			return nil, nil
		}
		password := c.Password
		if password == "" && (l.Type == "hysteria2" || l.Type == "hysteria") {
			password = c.Auth
		}
		if password == "" {
			return nil, nil
		}
		node := map[string]any{"type": l.Type, "password": password, "port": in.Port, "tls": true, "udp": true}
		switch l.Type {
		case "mixed", "socks", "http":
			node["type"] = "http"
			if l.Type != "http" && !l.TLS.Enabled {
				node["type"] = "socks5"
			}
			node["username"] = c.Email
			node["tls"] = l.TLS.Enabled
		case "naive":
			if !l.TLS.Enabled {
				return nil, nil
			}
			node["username"] = c.Email
			node["quic"] = firstString(l.Network) == "udp"
		case "shadowtls":
			if l.Version != 3 || l.Handshake.Server == "" {
				return nil, nil
			}
			node["version"], node["sni"] = 3, l.Handshake.Server
		case "snell":
			if l.PSK == "" || l.Version != 5 && l.Version != 6 {
				return nil, nil
			}
			node["tls"], node["version"], node["psk"], node["userkey"] = false, l.Version, l.PSK, password
			if l.Version == 5 {
				node["version"], node["obfs_mode"] = 4, l.ObfsMode
			} else {
				node["mode"] = l.Mode
			}
			delete(node, "password")
		default:
			if !l.TLS.Enabled {
				return nil, nil
			}
		}
		if ech != "" {
			node["ech-opts"] = map[string]any{"enable": true, "config": ech}
		}
		if l.Type == "hysteria" {
			if l.Up <= 0 || l.Down <= 0 {
				return nil, nil
			}
			node["auth-str"], node["up"], node["down"] = password, l.Down, l.Up
			delete(node, "password")
			if x, ok := l.Obfs.(string); ok && x != "" {
				node["obfs"] = x
			}
		}
		if l.Type == "hysteria2" && l.Obfs != nil {
			o, _ := l.Obfs.(map[string]any)
			key, _ := o["password"].(string)
			if o["type"] != "salamander" && o["type"] != "gecko" || key == "" {
				return nil, nil
			}
			node["obfs"], node["obfs-password"] = o["type"], key
			for _, k := range []string{"min_packet_size", "max_packet_size"} {
				if o[k] != nil {
					node[k] = o[k]
				}
			}
		}
		if l.TLS.ServerName != "" {
			node["sni"] = l.TLS.ServerName
		}
		if len(l.TLS.ALPN) > 0 {
			node["alpn"] = l.TLS.ALPN
		}
		if l.Type == "tuic" {
			node["uuid"] = c.ID
			node["udp-relay-mode"] = "native"
			node["congestion-controller"] = "cubic"
			if l.CongestionControl != "" {
				node["congestion-controller"] = l.CongestionControl
			}
		}
		return nil, node
	default:
		return nil, nil
	}
	copy := *in
	copy.Protocol = model.Protocol(l.Type)
	raw, _ := json.Marshal(settings)
	copy.Settings = string(raw)
	raw, _ = json.Marshal(stream)
	copy.StreamSettings = string(raw)
	return &copy, nil
}

func (s *SubService) singLink(in *model.Inbound, email string) string {
	clients, e := subscriptionClients(in)
	if e != nil || len(clients) != 1 || clients[0].Email != email {
		return ""
	}
	projected, node := singPublic(in, clients[0])
	if projected != nil {
		return s.getLink(projected, email)
	}
	if node == nil {
		return ""
	}
	if node["quic"] == true || node["obfs"] == "gecko" {
		return ""
	}
	node["server"] = strings.Trim(s.resolveInboundAddress(in), "[]")
	out := singNode(node)
	if out == nil {
		return ""
	}
	out["tag"] = in.Remark
	return singShareURL(out)
}
