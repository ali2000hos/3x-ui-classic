package sub

import "strings"

// How a client checks the server certificate is set on the inbound (tlsSettings.settings)
// and handed out with links and subscriptions.
func verifyCertName(tlsSetting map[string]any) string {
	settings, _ := tlsSetting["settings"].(map[string]any)
	name, _ := settings["verifyPeerCertByName"].(string)
	return name
}

// clientCertChecks fills an Xray client tlsSettings.
func clientCertChecks(clientSettings any, tlsSettings map[string]any) {
	server := map[string]any{"settings": clientSettings}
	if pins := certPins(server); pins != "" {
		tlsSettings["pinnedPeerCertSha256"] = pins
	}
	if verifyName := verifyCertName(server); verifyName != "" {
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
