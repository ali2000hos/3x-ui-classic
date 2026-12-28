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
	plain := map[string]string{}
	applyXhttpPaddingParams(map[string]any{}, plain)
	if len(plain) != 0 {
		t.Error(plain)
	}
}
