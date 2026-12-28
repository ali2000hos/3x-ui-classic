package sub

import "strings"

// How a client checks the server certificate is set on the inbound (tlsSettings.settings)
// and handed out with links and subscriptions.
func certChecks(clientSettings any) (pins, verifyName string) {
	m, _ := clientSettings.(map[string]any)
	list, _ := m["pinnedPeerCertSha256"].([]any)
	var out []string
	for _, p := range list {
		if s, ok := p.(string); ok && strings.TrimSpace(s) != "" {
			out = append(out, strings.TrimSpace(s))
		}
	}
	verifyName, _ = m["verifyPeerCertByName"].(string)
	return strings.Join(out, ","), verifyName
}

func applyCertChecks[V any](clientSettings any, params map[string]V, pinKey string, val func(string) V) {
	pins, verifyName := certChecks(clientSettings)
	if pins != "" {
		params[pinKey] = val(pins)
	}
	if verifyName != "" {
		params["vcn"] = val(verifyName)
	}
}

// clientCertChecks fills an Xray client tlsSettings.
func clientCertChecks(clientSettings any, tlsSettings map[string]any) {
	pins, verifyName := certChecks(clientSettings)
	if pins != "" {
		tlsSettings["pinnedPeerCertSha256"] = pins
	}
	if verifyName != "" {
		tlsSettings["verifyPeerCertByName"] = verifyName
	}
}

// applyClashCertChecks uses mihomo's names; it takes one pin and one name.
func applyClashCertChecks(proxy, tlsSettings map[string]any) {
	if pins, _ := tlsSettings["pinnedPeerCertSha256"].(string); pins != "" {
		pin, _, _ := strings.Cut(pins, ",")
		proxy["fingerprint"] = strings.ToLower(strings.ReplaceAll(pin, ":", ""))
	}
	if names, _ := tlsSettings["verifyPeerCertByName"].(string); names != "" {
		name, _, _ := strings.Cut(names, ",")
		proxy["name-cert-verify"] = strings.TrimSpace(name)
	}
}
