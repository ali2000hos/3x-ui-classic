package service

import "testing"

func TestVLESSFlowAllowed(t *testing.T) {
	enc := map[string]any{"decryption": "mlkem768x25519plus.native.600s.key"}
	off := map[string]any{"decryption": "none", "encryption": "none"}
	for _, c := range []struct {
		network, security string
		settings          map[string]any
		want              bool
	}{
		{"tcp", "tls", off, true},
		{"raw", "reality", off, true},
		{"tcp", "none", enc, false},
		{"xhttp", "reality", enc, true},
		{"xhttp", "none", enc, true},
		{"xhttp", "reality", off, false},
		{"ws", "tls", enc, false},
	} {
		if got := VLESSFlowAllowed(c.network, c.security, c.settings); got != c.want {
			t.Error(c.network, c.security, c.settings, got)
		}
	}
	seed := []any{1.0, 2.0, 3.0, 4.0}
	user := withCipher(map[string]any{"email": "a"}, map[string]any{"testseed": seed})
	if user["testseed"] == nil {
		t.Error("the live user lost the inbound's testseed")
	}
}
