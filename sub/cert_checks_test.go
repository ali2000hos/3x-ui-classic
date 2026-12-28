package sub

import "testing"

func TestCertChecksReachClients(t *testing.T) {
	stream := map[string]any{"tlsSettings": map[string]any{"serverName": "a.example", "settings": map[string]any{
		"pinnedPeerCertSha256": []any{"AA:BB", "cc"}, "verifyPeerCertByName": "b.example",
	}}}
	params := map[string]string{}
	applyShareTLSParams(stream, params)
	if params["pcs"] != "AA:BB,cc" || params["vcn"] != "b.example" {
		t.Fatal(params)
	}
	clash := map[string]any{}
	if td := (&SubClashService{}).tlsData(stream["tlsSettings"].(map[string]any)); td["verifyPeerCertByName"] != "b.example" {
		t.Fatal(td)
	}
	client := (&SubJsonService{}).tlsData(stream["tlsSettings"].(map[string]any))
	applyClashCertChecks(clash, client)
	if clash["fingerprint"] != "aabb" || clash["name-cert-verify"] != "b.example" {
		t.Fatal(clash, client)
	}
}
