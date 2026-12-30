package sub

import (
	"strings"
	"testing"
)

func TestXhttpLinkCarriesPlacement(t *testing.T) {
	params := map[string]string{}
	applyXhttpPaddingParams(map[string]any{"sessionPlacement": "header", "sessionKey": "X-Sid", "seqKey": ""}, params)
	if !strings.Contains(params["extra"], `"sessionKey":"X-Sid"`) || strings.Contains(params["extra"], "seqKey") {
		t.Error(params["extra"])
	}
	// a tunnel whose client sends larger uploads than the server takes carries no traffic
	limited := map[string]any{"sessionIDPlacement": "cookie", "sessionIDKey": "sid", "scMaxEachPostBytes": "50000"}
	params, obj := map[string]string{}, map[string]any{}
	applyXhttpPaddingParams(limited, params)
	applyXhttpPaddingObj(limited, obj)
	for _, want := range []string{`"sessionPlacement":"cookie"`, `"sessionIDPlacement":"cookie"`, `"sessionIDKey":"sid"`, `"scMaxEachPostBytes":"50000"`} {
		if !strings.Contains(params["extra"], want) {
			t.Errorf("missing %s in %s", want, params["extra"])
		}
	}
	if obj["scMaxEachPostBytes"] != "50000" || obj["sessionIDKey"] != "sid" {
		t.Error(obj)
	}
	plain := map[string]string{}
	applyXhttpPaddingParams(map[string]any{"scMaxEachPostBytes": "1000000"}, plain)
	if len(plain) != 0 {
		t.Error(plain)
	}
}

func TestXhttpLinkCarriesSessionID(t *testing.T) {
	xhttp := map[string]any{"sessionPlacement": "header", "sessionKey": "X-Sid", "sessionIDTable": "hex", "sessionIDLength": "8-16"}
	params := map[string]string{}
	applyXhttpPaddingParams(xhttp, params)
	obj := map[string]any{}
	applyXhttpPaddingObj(xhttp, obj)
	for _, want := range []string{`"sessionIDPlacement":"header"`, `"sessionIDKey":"X-Sid"`, `"sessionIDTable":"hex"`, `"sessionIDLength":"8-16"`} {
		if !strings.Contains(params["extra"], want) {
			t.Errorf("missing %s in %s", want, params["extra"])
		}
	}
	if obj["sessionIDTable"] != "hex" || obj["sessionIDKey"] != "X-Sid" {
		t.Error(obj)
	}
	for _, bad := range [][2]string{{"number", "9"}, {"a", "32"}, {"hex", "0-32"}, {"hex", ""}, {"a b", "32"}, {"", "32"}} {
		if validSessionID(bad[0], bad[1]) {
			t.Error("accepted", bad)
		}
	}
	if !validSessionID("number", "10") {
		t.Error("number 10 refused")
	}
}
