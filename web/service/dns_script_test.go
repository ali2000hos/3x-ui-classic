package service

import (
	"testing"
)

func TestConfineDNSScript(t *testing.T) {
	t.Setenv("XUI_BIN_FOLDER", "/opt/x/bin")
	if _, _, err := localLua([]byte(`{"Script":"../../etc/evil.lua","tag":"d"}`), false); err == nil {
		t.Fatal("accepted a DNS script outside bin")
	}
	for _, raw := range []string{`{"tag":"d"}`, `{"script":""}`, ``} {
		if out, found, err := localLua([]byte(raw), false); err != nil || found || string(out) != raw {
			t.Error(raw, string(out))
		}
	}
	if err := testDNSScript("/nonexistent", []byte(`{"tag":"d"}`)); err != nil {
		t.Fatal("the core was asked without a script:", err)
	}
}
