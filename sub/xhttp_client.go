package sub

import (
	"fmt"
	"strconv"
)

// Settings only the client uses; the panel stores them on the inbound to hand them out.
var xhttpClientFields = []string{"xmux"}

func applyXhttpClientFields(xhttp map[string]any, out map[string]any) {
	for _, field := range xhttpClientFields {
		if v, ok := xhttp[field].(map[string]any); ok && len(v) > 0 {
			out[field] = v
		}
	}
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
