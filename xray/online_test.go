package xray

import "testing"

func TestOnlineIP(t *testing.T) {
	for in, want := range map[string]string{
		"203.0.113.7": "203.0.113.7", "[2001:db8::1]": "2001:db8::1",
		"127.0.0.1": "", "[::1]": "", "@unix": "", "example.com": "",
	} {
		if got := onlineIP(in); got != want {
			t.Error(in, got)
		}
	}
}
