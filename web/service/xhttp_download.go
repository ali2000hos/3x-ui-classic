package service

import (
	"encoding/base64"
	"encoding/hex"
	"errors"
	"net"
	"strings"

	"github.com/mhsanaei/3x-ui/v2/web/entity"
)

// NormalizeXHTTPDownload prepares a decoded copy for export. The server must
// never receive the second dial target, and clients must never receive server keys.
func NormalizeXHTTPDownload(stream map[string]any) error {
	if stream["network"] != "xhttp" && stream["network"] != "splithttp" {
		return nil
	}
	stream["network"] = "xhttp"
	if stream["xhttpSettings"] == nil && stream["splithttpSettings"] != nil {
		stream["xhttpSettings"] = stream["splithttpSettings"]
	}
	delete(stream, "splithttpSettings")
	upload, _ := stream["xhttpSettings"].(map[string]any)
	if extra, ok := upload["extra"].(map[string]any); ok && (extra["downloadSettings"] != nil || upload["downloadSettings"] != nil) {
		if upload["downloadSettings"] != nil && extra["downloadSettings"] != nil {
			return errors.New("duplicate XHTTP download settings")
		}
		for k, v := range extra {
			if k != "mode" && k != "path" && k != "host" {
				upload[k] = v
			}
		}
		delete(upload, "extra")
	}
	if upload["downloadSettings"] == nil {
		return nil
	}
	if upload["mode"] == "stream-one" {
		return errors.New("XHTTP stream-one cannot use a separate download")
	}
	d, _ := upload["downloadSettings"].(map[string]any)
	address, _ := d["address"].(string)
	port, _ := d["port"].(float64)
	if !downloadHost(address) || port < 1 || port > 65535 || port != float64(int(port)) {
		return errors.New("invalid XHTTP download address or port")
	}
	if net, ok := d["network"]; ok && net != "xhttp" && net != "splithttp" {
		return errors.New("XHTTP download requires XHTTP transport")
	}
	d["network"] = "xhttp"
	if d["xhttpSettings"] == nil && d["splithttpSettings"] != nil {
		d["xhttpSettings"] = d["splithttpSettings"]
	}
	delete(d, "splithttpSettings")
	xh, ok := d["xhttpSettings"].(map[string]any)
	extra, okExtra := xh["extra"].(map[string]any)
	if !ok && d["xhttpSettings"] != nil || !okExtra && xh["extra"] != nil || xh["downloadSettings"] != nil || extra["downloadSettings"] != nil {
		return errors.New("invalid nested XHTTP download settings")
	}
	for k, v := range extra {
		if k != "mode" && k != "path" && k != "host" {
			xh[k] = v
		}
	}
	delete(xh, "extra")
	if !ok {
		xh = map[string]any{}
		d["xhttpSettings"] = xh
	}
	for _, k := range []string{"path", "host"} {
		if xh[k] == nil || xh[k] == "" {
			if upload[k] != nil {
				xh[k] = upload[k]
			}
		}
		if v, ok := xh[k].(string); xh[k] != nil && (!ok || strings.ContainsAny(v, "\r\n\x00")) {
			return errors.New("invalid XHTTP download path or host")
		}
	}
	for _, k := range []string{"xPaddingBytes", "xPaddingObfsMode", "xPaddingKey", "xPaddingHeader", "xPaddingPlacement", "xPaddingMethod", "sessionPlacement", "sessionKey", "sessionIDPlacement", "sessionIDKey", "sessionIDTable", "sessionIDLength", "seqPlacement", "seqKey"} {
		current := strings.Replace(k, "session", "sessionID", 1)
		if v, ok := upload[k]; ok && (current == k || upload[current] == nil) { // the old name is not needed beside the new one
			xh[k] = v
		}
	}
	for k := range d {
		switch k {
		case "security", "network", "address", "port", "xhttpSettings", "tlsSettings", "realitySettings", "sockopt", "finalmask":
		default:
			return errors.New("unsupported XHTTP download field")
		}
	}
	for _, k := range []string{"tlsSettings", "realitySettings"} {
		settings, ok := d[k].(map[string]any)
		if !ok && d[k] != nil {
			return errors.New("invalid XHTTP download security settings")
		}
		for key := range settings {
			switch strings.ToLower(key) {
			case "key", "keyfile", "privatekey", "certificates", "echserverkeys", "mldsa65seed", "settings":
				return errors.New("server-only field in XHTTP download")
			}
		}
		if settings["serverName"] != nil {
			name, ok := settings["serverName"].(string)
			if !ok || name != "" && !downloadHost(name) {
				return errors.New("invalid XHTTP download SNI")
			}
		}
	}
	switch d["security"] {
	case nil, "", "none":
		delete(d, "tlsSettings")
		delete(d, "realitySettings")
	case "tls":
		delete(d, "realitySettings")
		tls, _ := d["tlsSettings"].(map[string]any)
		if tls["alpn"] != nil {
			list, ok := tls["alpn"].([]any)
			if !ok {
				return errors.New("invalid XHTTP download ALPN")
			}
			for _, v := range list {
				if v != "h2" && v != "http/1.1" && v != "h3" {
					return errors.New("invalid XHTTP download ALPN")
				}
			}
		}
	case "reality":
		delete(d, "tlsSettings")
		reality, _ := d["realitySettings"].(map[string]any)
		key, _ := reality["publicKey"].(string)
		if key == "" {
			key, _ = reality["password"].(string)
		}
		raw, err := base64.RawURLEncoding.DecodeString(key)
		id, ok := reality["shortId"].(string)
		_, errID := hex.DecodeString(id)
		name, _ := reality["serverName"].(string)
		if err != nil || len(raw) != 32 || (!ok && reality["shortId"] != nil) || len(id) > 16 || errID != nil || name == "" {
			return errors.New("invalid XHTTP download REALITY SNI, public key or short ID")
		}
		delete(reality, "password")
		reality["publicKey"] = key
	default:
		return errors.New("invalid XHTTP download security")
	}
	return nil
}

func downloadHost(host string) bool {
	return net.ParseIP(host) != nil || entity.ValidDNSName(host) && strings.Trim(host, ".0123456789") != ""
}
