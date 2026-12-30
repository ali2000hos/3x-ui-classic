package service

import (
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/mhsanaei/3x-ui/v2/web/entity"
)

func vector(data []byte) ([]byte, []byte) {
	if len(data) < 2 {
		return nil, nil
	}
	n := int(binary.BigEndian.Uint16(data))
	if n == 0 || n > len(data)-2 {
		return nil, nil
	}
	return data[2 : n+2], data[n+2:]
}
func echRecord(b []byte) bool {
	if len(b) < 6 || binary.BigEndian.Uint16(b) != 0xfe0d {
		return false
	}
	config, rest := vector(b[2:])
	if len(rest) != 0 || len(config) < 4 {
		return false
	}
	key, after := vector(config[3:])
	if len(key) == 0 {
		return false
	}
	suites, tail := vector(after)
	if len(suites) == 0 || len(suites)%4 != 0 || len(tail) < 4 {
		return false
	}
	n := int(tail[1])
	if n == 0 || len(tail) < n+4 || !entity.ValidDNSName(string(tail[2:2+n])) {
		return false
	}
	return int(binary.BigEndian.Uint16(tail[2+n:])) == len(tail)-4-n
}

// ValidClientECH checks a public configuration list or DNS lookup, never server keys.
func ValidClientECH(raw, sni string) bool { return validECH(raw, false, sni) }

func validECH(raw string, server bool, sni string) bool {
	if raw == "" {
		return true
	}
	if !server && strings.Contains(raw, "://") {
		name, resolver, ok := strings.Cut(raw, "+")
		if !ok {
			name, resolver = sni, raw
		}
		// Without an SNI the core looks up the outbound address.
		return (!ok && name == "" || entity.ValidDNSName(name)) && entity.ValidResolver(resolver, true)
	}
	data, e := base64.StdEncoding.DecodeString(raw)

	if e != nil || len(data) == 0 {
		return false
	}
	if server {
		for len(data) > 0 {
			secret, rest := vector(data)
			config, next := vector(rest)
			if len(secret) == 0 || !echRecord(config) {
				return false
			}
			data = next
		}
		return true
	}
	list, extra := vector(data)
	if len(list) == 0 || len(extra) != 0 {
		return false
	}
	for len(list) > 0 {
		if len(list) < 4 {
			return false
		}
		size := int(binary.BigEndian.Uint16(list[2:])) + 4
		if size > len(list) || !echRecord(list[:size]) {
			return false
		}
		list = list[size:]
	}
	return true
}

// validateResolvers leaves values alone that the stored configuration already has.
func validateResolvers(raw string, stored ...string) error {
	if !strings.Contains(strings.ToLower(raw), "ech") && !strings.Contains(strings.ToLower(raw), "https") && !strings.Contains(raw, "\\") {
		return nil
	}
	var root any
	if json.Unmarshal([]byte(raw), &root) != nil {
		return errors.New("invalid resolver configuration")
	}
	known := map[string]bool{}
	var collect func(any)
	collect = func(v any) {
		switch t := v.(type) {
		case string:
			known[t] = true
		case []any:
			for _, c := range t {
				collect(c)
			}
		case map[string]any:
			for _, c := range t {
				collect(c)
			}
		}
	}
	for _, old := range stored {
		var v any
		if json.Unmarshal([]byte(old), &v) == nil {
			collect(v)
		}
	}
	var check func(any, string) error
	check = func(v any, sni string) error {
		switch t := v.(type) {
		case []any:
			for _, c := range t {
				if err := check(c, sni); err != nil {
					return err
				}
			}
		case map[string]any:
			for _, key := range []string{"serverName", "sni"} {
				if name, _ := t[key].(string); name != "" {
					sni = name
				}
			}
			for k, c := range t {
				switch strings.ToLower(k) {
				case "echserverkeys", "echconfiglist":
					if c == nil {
						continue
					}
					value, ok := c.(string)
					if !ok || !known[value] && !validECH(value, strings.EqualFold(k, "echServerKeys"), sni) {
						return errors.New("invalid ECH key list, configuration or resolver")
					}
				case "dns":
					if d, ok := c.(map[string]any); ok {
						if servers, ok := d["servers"].([]any); ok {
							for _, entry := range servers {
								if obj, ok := entry.(map[string]any); ok {
									entry = obj["address"]
								}
								a, _ := entry.(string)
								if strings.HasPrefix(strings.ToLower(strings.TrimSpace(a)), "https") && strings.Contains(a, ":") && !known[a] && !entity.ValidResolver(a, false) {
									return errors.New("invalid DoH URL, check HTTPS host, path and port")
								}
							}
						}
					}
				}
				if err := check(c, sni); err != nil {
					if tag, _ := t["tag"].(string); tag != "" {
						return fmt.Errorf("%s: %w", tag, err)
					}
					return err
				}
			}
		}
		return nil
	}
	return check(root, "")
}
