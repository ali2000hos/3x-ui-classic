package sub

import (
	"encoding/base64"
	"encoding/hex"
	"maps"
	"strings"
)

// certPins returns tlsSettings.settings.pinnedPeerCertSha256 as the comma separated hex
// the core reads. The panel stores a string; upstream 3.x databases hold a list, maybe of
// base64. Anything that is not a SHA-256 is dropped: the core refuses the whole config.
func certPins(tlsSetting map[string]any) string {
	settings, _ := tlsSetting["settings"].(map[string]any)
	var entries []string
	switch raw := settings["pinnedPeerCertSha256"].(type) {
	case string:
		entries = strings.Split(raw, ",")
	case []any:
		for _, v := range raw {
			s, _ := v.(string)
			entries = append(entries, s)
		}
	}
	pins := make([]string, 0, len(entries))
	for _, entry := range entries {
		entry = strings.TrimSpace(entry)
		sum, err := hex.DecodeString(strings.ReplaceAll(entry, ":", ""))
		if err != nil || len(sum) != 32 {
			sum, err = base64.StdEncoding.DecodeString(entry)
		}
		if err == nil && len(sum) == 32 {
			pins = append(pins, hex.EncodeToString(sum))
		}
	}
	return strings.Join(pins, ",")
}

// fingerprintForCipherSuites returns the fingerprint a client needs for cs to apply: the
// core ignores cipherSuites under every uTLS fingerprint and reads an empty one as chrome.
func fingerprintForCipherSuites(fp, cs string) string {
	if cs != "" && fp == "" {
		return "unsafe"
	}
	return fp
}

// tlsShareExtras are the TLS values of a link beyond sni, alpn and fp, by parameter name.
func tlsShareExtras(tlsSetting map[string]any) map[string]string {
	extras := map[string]string{}
	if cs, _ := tlsSetting["cipherSuites"].(string); cs != "" {
		extras["cs"] = cs
	}
	if pins := certPins(tlsSetting); pins != "" {
		extras["pcs"] = pins
	}
	if name := verifyCertName(tlsSetting); name != "" {
		extras["vcn"] = name
	}
	if ech := echConfig(tlsSetting); ech != "" {
		extras["ech"] = ech
	}
	return extras
}

// tlsOnlyParam reports whether a link parameter is meaningless once TLS is turned off.
func tlsOnlyParam(key string) bool {
	switch key {
	case "alpn", "sni", "fp", "cs", "pcs", "vcn", "ech":
		return true
	}
	return false
}

// addClientTLSExtras adds the same values to the TLS settings of a JSON subscription.
func addClientTLSExtras(server, client map[string]any) {
	if cs, _ := server["cipherSuites"].(string); cs != "" {
		client["cipherSuites"] = cs
		fp, _ := client["fingerprint"].(string)
		client["fingerprint"] = fingerprintForCipherSuites(fp, cs)
	}
	clientCertChecks(server["settings"], client)
	if ech := echConfig(server); ech != "" {
		client["echConfigList"] = ech
	}
}

// echConfig returns the ECH value the admin set for clients.
func echConfig(tlsSetting map[string]any) string {
	settings, _ := tlsSetting["settings"].(map[string]any)
	ech, _ := settings["echConfigList"].(string)
	return ech
}

// proxyECH is the ECH value of one external proxy, which replaces the inbound's.
func proxyECH(externalProxy any) string {
	ep, _ := externalProxy.(map[string]any)
	ech, _ := ep["echConfigList"].(string)
	return strings.TrimSpace(ech)
}

// withProxyECH puts an external proxy's ECH value into a copy of a JSON stream.
func withProxyECH(stream map[string]any, externalProxy any) map[string]any {
	ech := proxyECH(externalProxy)
	tlsSettings, _ := stream["tlsSettings"].(map[string]any)
	if ech == "" || stream["security"] != "tls" {
		return stream
	}
	tlsSettings = maps.Clone(tlsSettings)
	if tlsSettings == nil {
		tlsSettings = map[string]any{}
	}
	tlsSettings["echConfigList"] = ech
	stream = maps.Clone(stream)
	stream["tlsSettings"] = tlsSettings
	return stream
}
