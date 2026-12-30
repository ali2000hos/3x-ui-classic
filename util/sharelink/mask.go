package sharelink

import (
	"encoding/json"
	"strconv"
	"strings"
)

// finalMask reads "fm", the server's Final Mask as JSON, filling in what the panel's form
// fills in. A malformed one is ignored, as in the JavaScript; nil when there is none.
func finalMask(fm string) object {
	var in object
	if json.Unmarshal([]byte(fm), &in) != nil {
		return nil
	}
	out := object{}
	for _, kind := range []string{"tcp", "udp"} {
		list, _ := in[kind].([]any)
		for _, item := range list {
			mask, ok := item.(object)
			if !ok {
				return nil
			}
			if kind == "tcp" {
				tcpMask(mask)
			} else {
				udpMask(mask)
			}
		}
		if len(list) > 0 {
			out[kind] = list
		}
	}
	if quic, ok := in["quicParams"].(object); ok && len(quic) > 0 {
		out["quicParams"] = quicParams(quic)
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

// maskSettings returns the type and the settings of a mask, filled in.
func maskSettings(mask object, def string) (string, object) {
	kind, _ := mask["type"].(string)
	if !truthy(mask["type"]) {
		kind, mask["type"] = def, def
	}
	settings, ok := mask["settings"].(object)
	if !ok {
		settings = object{}
		mask["settings"] = settings
	}
	return kind, settings
}

// cleanItems drops the half of a packet item that its type does not use.
func cleanItems(value any) {
	list, _ := value.([]any)
	for _, raw := range list {
		switch item := raw.(type) {
		case []any:
			cleanItems(item)
		case object:
			if item["type"] == "array" {
				delete(item, "packet")
			} else {
				delete(item, "rand")
				delete(item, "randRange")
			}
		}
	}
}

func tcpMask(mask object) {
	switch kind, settings := maskSettings(mask, "fragment"); kind {
	case "header-custom":
		cleanItems(settings["clients"])
		cleanItems(settings["servers"])
	case "fragment":
		if settings["packets"] == nil {
			settings["packets"] = "tlshello"
		}
		if settings["length"] == nil {
			settings["length"] = "100-200"
		}
		// the core refuses a zero length
		if lengths, _ := settings["lengths"].([]any); len(lengths) == 0 && !(parseInt(settings["length"]) > 0) {
			settings["length"] = "100-200"
		}
	}
}

func udpMask(mask object) {
	switch kind, settings := maskSettings(mask, "salamander"); kind {
	case "noise":
		cleanItems(settings["noise"])
	case "header-custom":
		cleanItems(settings["client"])
		cleanItems(settings["server"])
	}
}

// parseInt is JavaScript's: the leading digits, 0 without any.
func parseInt(value any) int64 {
	s, ok := value.(string)
	if f, isNumber := value.(float64); isNumber {
		return int64(f)
	} else if !ok {
		return 0
	}
	s = strings.TrimSpace(s)
	end := 0
	for end < len(s) && (s[end] >= '0' && s[end] <= '9' || end == 0 && (s[0] == '-' || s[0] == '+')) {
		end++
	}
	n, _ := strconv.ParseInt(s[:end], 10, 64)
	return n
}

func quicParams(in object) object {
	out := object{"congestion": "bbr"}
	if v, ok := in["congestion"]; ok {
		out["congestion"] = v
	}
	keep := []string{"debug", "udpHop", "disablePathMTUDiscovery"}
	if out["congestion"] == "brutal" || out["congestion"] == "force-brutal" {
		keep = append(keep, "brutalUp", "brutalDown")
	}
	for _, key := range keep {
		if truthy(in[key]) {
			out[key] = in[key]
		}
	}
	if hop, ok := out["udpHop"].(object); ok {
		out["udpHop"] = filled(object{"ports": hop["ports"], "interval": hop["interval"]})
	}
	for key, def := range map[string]float64{"initStreamReceiveWindow": 8388608, "maxStreamReceiveWindow": 8388608,
		"initConnectionReceiveWindow": 20971520, "maxConnectionReceiveWindow": 20971520,
		"maxIdleTimeout": 30, "keepAlivePeriod": 5, "maxIncomingStreams": 1024} {
		value, ok := in[key]
		if !ok {
			value = def
		}
		number, _ := value.(float64)
		if number > 0 && !(key == "maxIdleTimeout" && number == 30) {
			out[key] = value
		}
	}
	return out
}
