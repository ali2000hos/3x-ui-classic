package sub

import "testing"

func TestHostPort(t *testing.T) {
	for host, want := range map[string]string{
		"a.example.com": "a.example.com:443", // ordinary links stay byte for byte
		"192.0.2.1":     "192.0.2.1:443",
		"2001:db8::1":   "[2001:db8::1]:443",
		"[2001:db8::1]": "[2001:db8::1]:443",
	} {
		if got := hostPort(host, 443); got != want {
			t.Errorf("hostPort(%q) = %q, want %q", host, got, want)
		}
	}
}
