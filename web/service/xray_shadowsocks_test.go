package service

import "testing"

func TestSetShadowsocksClientMethods(t *testing.T) {
	for inbound, want := range map[string]any{
		"chacha20-ietf-poly1305":  "chacha20-ietf-poly1305",
		"2022-blake3-aes-256-gcm": nil,
	} {
		clients := []any{map[string]any{}, map[string]any{"method": "stale"}}
		setShadowsocksClientMethods(map[string]any{"method": inbound}, clients)
		for i, c := range clients {
			if got := c.(map[string]any)["method"]; got != want {
				t.Errorf("%s client %d: got %v, want %v", inbound, i, got, want)
			}
		}
	}
}
