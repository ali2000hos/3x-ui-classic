package sub

import (
	"maps"
	"strings"
)

// An external proxy entry may name its own SNI, uTLS fingerprint and ALPN. They
// replace the inbound's values in what clients get for that entry, when it uses TLS.
func endpointTLS(ep map[string]any) (sni, fingerprint string, alpn []string) {
	sni, _ = ep["sni"].(string)
	fingerprint, _ = ep["fingerprint"].(string)
	list, _ := ep["alpn"].([]any)
	for _, a := range list {
		if s, ok := a.(string); ok && s != "" {
			alpn = append(alpn, s)
		}
	}
	return sni, fingerprint, alpn
}

// applyEndpointParams fills share link params; sniKey etc. are also the vmess keys.
func applyEndpointParams[V any](params map[string]V, ep map[string]any, val func(string) V) {
	sni, fingerprint, alpn := endpointTLS(ep)
	if sni != "" { // another server's certificate: the inbound's checks do not apply
		delete(params, "pcs")
		delete(params, "vcn")
		delete(params, "pinSHA256")
	}
	for k, v := range map[string]string{"sni": sni, "fp": fingerprint, "alpn": strings.Join(alpn, ",")} {
		if v != "" {
			params[k] = val(v)
		}
	}
}

// endpointTLSSettings returns a copy of client-side tlsSettings (serverName,
// fingerprint, alpn) with the entry's values.
func endpointTLSSettings(tlsSettings any, ep map[string]any) map[string]any {
	out := map[string]any{}
	if m, ok := tlsSettings.(map[string]any); ok {
		maps.Copy(out, m)
	}
	sni, fingerprint, alpn := endpointTLS(ep)
	if sni != "" {
		out["serverName"] = sni
		delete(out, "pinnedPeerCertSha256")
		delete(out, "verifyPeerCertByName")
	}
	if fingerprint != "" {
		out["fingerprint"] = fingerprint
	}
	if len(alpn) > 0 {
		out["alpn"] = alpn
	}
	return out
}

func applyClashEndpointTLS(proxy map[string]any, ep map[string]any) {
	isHysteria := proxy["type"] == "hysteria" || proxy["type"] == "hysteria2"
	if proxy["reality-opts"] != nil || (!isHysteria && proxy["tls"] != true) {
		return
	}
	sni, fingerprint, alpn := endpointTLS(ep)
	if sni != "" {
		delete(proxy, "fingerprint")
		delete(proxy, "name-cert-verify")
		if !isHysteria {
			proxy["servername"] = sni
		}
		if isHysteria || proxy["type"] == "trojan" {
			proxy["sni"] = sni
		}
	}
	if fingerprint != "" {
		proxy["client-fingerprint"] = fingerprint
	}
	if len(alpn) > 0 {
		proxy["alpn"] = alpn
	}
}
