package service

import "testing"

func TestShadowsocks2022NeverLeftWithoutAUser(t *testing.T) {
	for method, locked := range map[string]int{"2022-blake3-aes-128-gcm": 1, "2022-blake3-aes-256-gcm": 1, "chacha20-ietf-poly1305": 0} {
		if got := len(lockShadowsocks2022(map[string]any{"method": method})); got != locked {
			t.Error(method, got)
		}
	}
}
