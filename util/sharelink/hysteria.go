package sharelink

import (
	"errors"
	"fmt"
	"strconv"
	"strings"
)

// hysteria reads a Hysteria 2 link, which always runs over TLS.
func hysteria(rest string) (object, string, error) {
	p := split(rest)
	if p.user == "" { // also every Hysteria 1 link, which the core cannot speak
		return nil, "", errors.New("no password before \"@\" (Hysteria 1 is not supported)")
	}
	host, port, err := hostPort(p.hostport)
	if err != nil {
		return nil, "", err
	}
	q := query(p.query)
	alpn := q["alpn"]
	if alpn == "" {
		alpn = "h3"
	}
	pins := q["pinSHA256"]
	if pins == "" {
		pins = q["pcs"]
	}

	settings := object{"version": 2, "auth": decode(p.user), "congestion": q["congestion"],
		"up": or(q, "up", "0"), "down": or(q, "down", "0"),
		"initStreamReceiveWindow": 8388608, "maxStreamReceiveWindow": 8388608,
		"initConnectionReceiveWindow": 20971520, "maxConnectionReceiveWindow": 20971520,
		"maxIdleTimeout": 30, "keepAlivePeriod": 2, "disablePathMTUDiscovery": q["disablePathMTUDiscovery"] == "true"}
	number := func(out object, key, value string) {
		if n := parseInt(value); n != 0 || strings.HasPrefix(strings.TrimSpace(value), "0") {
			out[key] = n
		} else {
			delete(out, key)
		}
	}
	for _, key := range []string{"initStreamReceiveWindow", "maxStreamReceiveWindow", "initConnectionReceiveWindow",
		"maxConnectionReceiveWindow", "maxIdleTimeout", "keepAlivePeriod"} {
		if v, ok := q[key]; ok {
			number(settings, key, v)
		}
	}
	if ports := q["udphopPort"]; ports != "" {
		hop := object{"port": ports}
		low, high := or(q, "udphopIntervalMin", "30"), or(q, "udphopIntervalMax", "30")
		if one, ok := q["udphopInterval"]; ok {
			low, high = one, one
		}
		number(hop, "intervalMin", low)
		number(hop, "intervalMax", high)
		settings["udphop"] = hop
	}

	stream := object{"network": "hysteria", "security": "tls", "hysteriaSettings": settings,
		"tlsSettings": tlsSettings(q["sni"], strings.Split(alpn, ","), q["fp"], q["ech"], q["vcn"], pins, q["cs"])}
	mask := finalMask(q["fm"])
	// links from other tools name the obfuscation in their own fields
	if q["fm"] == "" && q["obfs"] != "" && q["obfs"] != "none" {
		password := q["obfs-password"]
		if (q["obfs"] != "salamander" && q["obfs"] != "gecko") || password == "" {
			return nil, "", errors.New("unsupported obfuscation, or one without a password")
		}
		salamander := object{"password": password}
		if q["obfs"] == "gecko" { // salamander with a packet size; the JavaScript drops it
			low, errLow := strconv.Atoi(q["minPacketSize"])
			high, errHigh := strconv.Atoi(q["maxPacketSize"])
			if errLow != nil || errHigh != nil || low <= 0 || high < low || high > 2048 {
				return nil, "", errors.New("gecko needs minPacketSize and maxPacketSize")
			}
			salamander["packetSize"] = fmt.Sprintf("%d-%d", low, high)
		}
		mask = object{"udp": []any{object{"type": "salamander", "settings": salamander}}}
	}
	if mask != nil {
		stream["finalmask"] = mask
	}

	name := decode(p.fragment)
	if name == "" {
		name = fmt.Sprintf("out-hysteria-%d", port)
	}
	return outbound("hysteria", object{"address": host, "port": port, "version": 2}, stream), name, nil
}
