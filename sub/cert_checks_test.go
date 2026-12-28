package sub

import (
	"strings"
	"testing"
)

func TestCertChecksReachClients(t *testing.T) {
	stream := map[string]any{"tlsSettings": map[string]any{"serverName": "a.example", "settings": map[string]any{
		"pinnedPeerCertSha256": []any{strings.Repeat("AA:", 31) + "AA", strings.Repeat("cc", 32)}, "verifyPeerCertByName": "b.example",
	}}}
	params := map[string]string{}
	applyShareTLSParams(stream, params)
	if params["pcs"] != strings.Repeat("aa", 32)+","+strings.Repeat("cc", 32) || params["vcn"] != "b.example" {
		t.Fatal(params)
	}
	clash := map[string]any{}
	if td := (&SubClashService{}).tlsData(stream["tlsSettings"].(map[string]any)); td["verifyPeerCertByName"] != "b.example" {
		t.Fatal(td)
	}
	client := (&SubJsonService{}).tlsData(stream["tlsSettings"].(map[string]any))
	applyClashCertChecks(clash, client)
	if clash["fingerprint"] != strings.Repeat("aa", 32) || clash["name-cert-verify"] != "b.example" {
		t.Fatal(clash, client)
	}
}
