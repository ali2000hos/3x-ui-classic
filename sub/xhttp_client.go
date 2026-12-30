package sub

import (
	"fmt"
	"strconv"
)

// Settings only the client uses; the panel stores them on the inbound to hand them out.
var xhttpClientFields = []string{"xmux", "downloadSettings"}

func applyXhttpClientFields(xhttp map[string]any, out map[string]any) {
	for _, field := range xhttpClientFields {
		if v, ok := xhttp[field].(map[string]any); ok && len(v) > 0 {
			out[field] = v
		}
	}
	// the server refuses a larger upload than its own limit, so the client must know it; the
	// 2.9.4 form stored the core's default, which must not change existing links
	if v := xhttp["scMaxEachPostBytes"]; v != nil && v != "" && v != "1000000" && v != 1e6 {
		out["scMaxEachPostBytes"] = v
	}
}

// clashDownloadSettings is the download endpoint under mihomo's names. Mihomo fills
// what is left out from the upload side, so TLS is stated in full.
func clashDownloadSettings(down map[string]any) map[string]any {
	security, _ := down["security"].(string)
	port := down["port"]
	if n, ok := port.(float64); ok { // YAML would write 443.0
		port = int(n)
	}
	out := map[string]any{
		"server": down["address"], "port": port,
		"tls":          security == "tls" || security == "reality",
		"reality-opts": map[string]any{"public-key": ""},
	}
	settings, _ := down[security+"Settings"].(map[string]any)
	for src, dst := range map[string]string{"serverName": "servername", "fingerprint": "client-fingerprint", "alpn": "alpn"} {
		if v, ok := settings[src]; ok {
			out[dst] = v
		}
	}
	if security == "reality" {
		key, _ := settings["publicKey"].(string)
		if key == "" {
			key, _ = settings["password"].(string)
		}
		shortID, _ := settings["shortId"].(string)
		// Xray 26.9.8+ rejects REALITY handshakes without an ML-KEM key share.
		out["reality-opts"] = map[string]any{"public-key": key, "short-id": shortID, "support-x25519mlkem768": true}
	}
	xhttp, _ := down["xhttpSettings"].(map[string]any)
	for _, key := range []string{"path", "host"} {
		if v, ok := xhttp[key].(string); ok && v != "" {
			out[key] = v
		}
	}
	if xmux, ok := xhttp["xmux"].(map[string]any); ok {
		out["reuse-settings"] = clashReuseSettings(xmux)
	}
	return out
}

// clashReuseSettings is XMUX under mihomo's names.
func clashReuseSettings(xmux map[string]any) map[string]any {
	out := map[string]any{}
	for src, dst := range map[string]string{
		"maxConcurrency":   "max-concurrency",
		"maxConnections":   "max-connections",
		"cMaxReuseTimes":   "c-max-reuse-times",
		"hMaxRequestTimes": "h-max-request-times",
		"hMaxReusableSecs": "h-max-reusable-secs",
	} {
		switch v := xmux[src].(type) {
		case float64:
			if v != 0 { // %v would write 1000000 as 1e+06
				out[dst] = strconv.FormatFloat(v, 'f', -1, 64)
			}
		case string:
			if v != "" && v != "0" {
				out[dst] = fmt.Sprint(v)
			}
		}
	}
	if v, ok := xmux["hKeepAlivePeriod"].(float64); ok && v != 0 {
		out["h-keep-alive-period"] = int(v)
	}
	return out
}
