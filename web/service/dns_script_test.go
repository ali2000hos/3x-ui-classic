package service

import (
	"encoding/json"
	"path/filepath"
	"testing"
)

func TestConfineDNSScript(t *testing.T) {
	t.Setenv("XUI_BIN_FOLDER", "/opt/x/bin")
	out, found := confineDNSScript([]byte(`{"Script":"../../etc/evil.lua","tag":"d"}`))
	var got map[string]string
	if err := json.Unmarshal(out, &got); err != nil || !found {
		t.Fatal(string(out), found, err)
	}
	if got["Script"] != filepath.Join("/opt/x/bin", "evil.lua") || got["tag"] != "d" {
		t.Fatal(got)
	}
	for _, raw := range []string{`{"tag":"d"}`, `{"script":""}`, ``} {
		if out, found := confineDNSScript([]byte(raw)); found || string(out) != raw {
			t.Error(raw, string(out))
		}
	}
	if err := testDNSScript("/nonexistent", []byte(`{"tag":"d"}`)); err != nil {
		t.Fatal("the core was asked without a script:", err)
	}
}
