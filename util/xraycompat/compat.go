// Package xraycompat translates configs from the 2.9 shape, which the panel's forms
// and database keep, into the shape the pinned xray-core loads. It runs where a config
// leaves the panel for the core. Rewrites follow upstream 3x-ui v3.13.0.
package xraycompat

import (
	"bytes"
	"encoding/json"
	"fmt"
	"slices"
	"strconv"
	"strings"
)

// Outbounds translates a JSON array of outbounds, returning raw itself when nothing changed.
func Outbounds(raw []byte) []byte {
	return rewrite(raw, func(list []any) bool { return OutboundList(list) })
}

// Inbound translates one inbound object, returning raw itself when nothing changed.
func Inbound(raw []byte) []byte {
	return rewrite(raw, func(inbound map[string]any) bool {
		protocol, _ := inbound["protocol"].(string)
		settings, _ := inbound["settings"].(map[string]any)
		stream, _ := inbound["streamSettings"].(map[string]any)
		changed := inboundSettings(protocol, settings)
		return Stream(stream) || changed
	})
}

// InboundSettingsJSON translates an inbound's settings, returning raw itself when nothing changed.
func InboundSettingsJSON(protocol string, raw []byte) []byte {
	return rewrite(raw, func(settings map[string]any) bool { return inboundSettings(protocol, settings) })
}

// inboundSettings fixes two things that stop the core, older versions included.
func inboundSettings(protocol string, settings map[string]any) bool {
	switch protocol {
	case "masque":
		changed := false
		clients, _ := settings["clients"].([]any)
		for _, item := range clients {
			if c, ok := item.(map[string]any); ok {
				changed = renameKey(c, "password", "pass") || changed
			}
		}
		return changed
	case "tunnel", "dokodemo-door":
		// the forms keep the old names; the core's current ones are these
		changed := renameKey(settings, "network", "allowedNetwork")
		changed = renameKey(settings, "address", "rewriteAddress") || changed
		return renameKey(settings, "port", "rewritePort") || changed
	case "vless":
		// "reverse": null only records that the panel form removed the tag
		changed := false
		clients, _ := settings["clients"].([]any)
		for _, entry := range clients {
			if client, ok := entry.(map[string]any); ok {
				if reverse, present := client["reverse"]; present && reverse == nil {
					delete(client, "reverse")
					changed = true
				}
			}
		}
		return changed
	case "tun":
		// 2.9 forms save an [IPv4, IPv6] pair; the core takes one number
		if pair, ok := settings["mtu"].([]any); ok {
			delete(settings, "mtu")
			if len(pair) > 0 {
				settings["mtu"] = pair[0]
			}
			return true
		}
	case "shadowsocks":
		// this method is single-user, but the API and bot can still add clients
		clients, _ := settings["clients"].([]any)
		if settings["method"] == "2022-blake3-chacha20-poly1305" && len(clients) > 0 {
			delete(settings, "clients")
			return true
		}
	}
	return false
}

// StreamJSON translates a streamSettings object, returning raw itself when nothing changed.
func StreamJSON(raw []byte) []byte {
	return rewrite(raw, Stream)
}

func rewrite[T any](raw []byte, edit func(T) bool) []byte {
	var value T
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber() // keep numbers exactly as written
	if decoder.Decode(&value) != nil || !edit(value) {
		return raw
	}
	out, err := json.Marshal(value)
	if err != nil {
		return raw
	}
	return out
}

// OutboundList translates decoded outbounds in place.
func OutboundList(list []any) bool {
	changed := false
	for _, entry := range list {
		outbound, ok := entry.(map[string]any)
		if !ok {
			continue
		}
		protocol, _ := outbound["protocol"].(string)
		settings, _ := outbound["settings"].(map[string]any)
		stream, _ := outbound["streamSettings"].(map[string]any)
		changed = flattenServer(protocol, settings) || changed
		changed = liftMux(protocol, outbound, settings) || changed
		changed = renameDNSReject(protocol, settings) || changed
		changed = Stream(stream) || changed
	}
	return changed
}

// flattenServer lifts vnext[0]/servers[0] and its first user into settings.
// The core refuses the nested lists and does not start.
func flattenServer(protocol string, settings map[string]any) bool {
	var key string
	switch protocol {
	case "vmess", "vless":
		key = "vnext"
	case "trojan", "shadowsocks", "socks", "http":
		key = "servers"
	}
	nested, found := settings[key]
	if !found {
		return false
	}
	delete(settings, key)
	if address, _ := settings["address"].(string); address != "" {
		return true
	}
	for field, value := range first(nested) {
		if field != "users" {
			settings[field] = value
			continue
		}
		for userField, userValue := range first(value) {
			settings[userField] = userValue
		}
	}
	return true
}

func first(list any) map[string]any {
	entries, _ := list.([]any)
	if len(entries) == 0 {
		return nil
	}
	entry, _ := entries[0].(map[string]any)
	return entry
}

// liftMux moves "mux", now silently ignored, into the settings.multiplex the core reads.
func liftMux(protocol string, outbound, settings map[string]any) bool {
	mux, found := outbound["mux"].(map[string]any)
	if _, present := outbound["mux"]; !present {
		return false
	}
	delete(outbound, "mux")
	if enabled, _ := mux["enabled"].(bool); !found || !enabled || settings == nil || (protocol != "vless" && protocol != "vmess") {
		return true
	}
	multiplex := map[string]any{}
	concurrency := number(mux["concurrency"])
	if concurrency == 0 {
		concurrency = 8 // what older cores used for 0
	}
	if flow, _ := settings["flow"].(string); flow != "" {
		concurrency = -1 // no traffic passes through Vision with TCP mux
	}
	if concurrency > 0 {
		multiplex["maxInnerConns"] = concurrency
	}
	if xudp := number(mux["xudpConcurrency"]); xudp > 0 {
		multiplex["xudpMaxInnerConns"] = xudp
	}
	if len(multiplex) > 0 {
		if udp443, _ := mux["xudpProxyUDP443"].(string); udp443 != "" {
			multiplex["xudpProxyUDP443"] = udp443
		}
		settings["multiplex"] = multiplex
	}
	return true
}

func number(value any) int64 {
	n, _ := value.(json.Number)
	i, _ := n.Int64()
	return i
}

func renameDNSReject(protocol string, settings map[string]any) bool {
	if protocol != "dns" {
		return false
	}
	changed := false
	rules, _ := settings["rules"].([]any)
	for _, entry := range rules {
		rule, ok := entry.(map[string]any)
		if !ok {
			continue
		}
		if rule["action"] == "reject" {
			rule["action"] = "return"
			changed = true
		}
		// the core reads a numeric 0 as "no qtype", which matches every query
		for _, key := range []string{"qtype", "qType"} {
			if rule[key] == json.Number("0") {
				rule[key] = "0"
				changed = true
			}
		}
	}
	return changed
}

// Stream translates decoded streamSettings in place.
func Stream(stream map[string]any) bool {
	if stream == nil {
		return false
	}
	changed := replaceKcpMasks(stream)
	changed = replaceQuicParams(stream) || changed
	changed = wrapXDNSLists(stream) || changed
	for _, key := range []string{"xhttpSettings", "splithttpSettings"} {
		xhttp, _ := stream[key].(map[string]any)
		extra, _ := xhttp["extra"].(map[string]any)
		for _, settings := range []map[string]any{xhttp, extra} {
			changed = renameKey(settings, "sessionPlacement", "sessionIDPlacement") || changed
			changed = renameKey(settings, "sessionKey", "sessionIDKey") || changed
			changed = raisePostRange(settings) || changed
			download, _ := settings["downloadSettings"].(map[string]any)
			changed = Stream(download) || changed
		}
	}
	return changed
}

func renameKey(m map[string]any, old, new string) bool {
	value, found := m[old]
	if !found {
		return false
	}
	delete(m, old)
	if _, exists := m[new]; !exists && value != "" {
		m[new] = value
	}
	return true
}

// replaceKcpMasks folds the eight removed mKCP mask types into "mkcp-legacy".
func replaceKcpMasks(stream map[string]any) bool {
	finalmask, _ := stream["finalmask"].(map[string]any)
	masks, _ := finalmask["udp"].([]any)
	changed := false
	for _, entry := range masks {
		mask, ok := entry.(map[string]any)
		if !ok {
			continue
		}
		settings, _ := mask["settings"].(map[string]any)
		var header, value any = "", ""
		switch mask["type"] {
		case "mkcp-original":
		case "mkcp-aes128gcm":
			value = settings["password"]
		case "header-dns":
			header, value = "dns", settings["domain"]
		case "header-dtls", "header-srtp", "header-utp", "header-wechat", "header-wireguard":
			header = strings.TrimPrefix(mask["type"].(string), "header-")
		default:
			continue
		}
		if value == nil {
			value = ""
		}
		mask["type"] = "mkcp-legacy"
		mask["settings"] = map[string]any{"header": header, "value": value}
		changed = true
	}
	return changed
}

// wrapXDNSLists turns the plain string lists the forms save for "xdns" masks into the
// objects the core reads now; strings make it refuse the whole config.
func wrapXDNSLists(stream map[string]any) bool {
	finalmask, _ := stream["finalmask"].(map[string]any)
	masks, _ := finalmask["udp"].([]any)
	changed := false
	for _, entry := range masks {
		mask, _ := entry.(map[string]any)
		if mask["type"] != "xdns" {
			continue
		}
		settings, _ := mask["settings"].(map[string]any)
		domains, _ := settings["domains"].([]any)
		resolvers, _ := settings["resolvers"].([]any)
		names := plainStrings(domains)
		var addrs []any
		for _, value := range plainStrings(resolvers) {
			// the old client form wrote "domain+udp://server:port"
			if domain, addr, found := strings.Cut(value.(string), "+"); found {
				if !slices.Contains(names, any(domain)) {
					names = append(names, domain)
				}
				value = addr
			}
			addrs = append(addrs, value)
		}
		if len(names) > 0 {
			settings["domains"] = []any{map[string]any{"names": names}}
			changed = true
		}
		if len(addrs) > 0 {
			settings["resolvers"] = []any{map[string]any{"addrs": addrs}}
			changed = true
		}
	}
	return changed
}

// plainStrings returns list when it holds strings (the old shape), and nil otherwise.
func plainStrings(list []any) []any {
	for _, value := range list {
		if _, ok := value.(string); !ok {
			return nil
		}
	}
	return list
}

// replaceQuicParams fixes what stops the core: numeric bandwidths (it reads strings, so
// such a value never loaded) and Hysteria-only "brutal" on XHTTP.
func replaceQuicParams(stream map[string]any) bool {
	finalmask, _ := stream["finalmask"].(map[string]any)
	quic, _ := finalmask["quicParams"].(map[string]any)
	changed := false
	for _, key := range []string{"brutalUp", "brutalDown"} {
		if _, numeric := quic[key].(json.Number); numeric {
			delete(quic, key)
			changed = true
		}
	}
	network, _ := stream["network"].(string)
	if (network == "xhttp" || network == "splithttp") && quic["congestion"] == "brutal" {
		quic["congestion"] = "bbr"
		changed = true
	}
	return changed
}

// raisePostRange lifts an scMaxEachPostBytes range that starts below 1.
func raisePostRange(xhttp map[string]any) bool {
	const key = "scMaxEachPostBytes"
	value, found := xhttp[key]
	if !found {
		return false
	}
	low, high, isRange := strings.Cut(fmt.Sprint(value), "-")
	if !isRange {
		high = low
	}
	from, errFrom := strconv.Atoi(low)
	to, errTo := strconv.Atoi(high)
	if errFrom != nil || errTo != nil || from > 0 || (from == 0 && to == 0) {
		return false
	}
	if to <= 0 {
		delete(xhttp, key)
	} else {
		xhttp[key] = fmt.Sprintf("1-%d", to)
	}
	return true
}
