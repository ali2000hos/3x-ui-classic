package xray

import "testing"

// a stored client carries its lists as []any, a freshly posted one as []string
func TestWireguardAccount(t *testing.T) {
	key := "HIgo9xNzJMWLKASShiTqIybxZ0U3wGLiUeJ1PKf8ykw="
	for _, allowed := range []any{[]string{"10.0.0.2/32"}, []any{"10.0.0.2/32"}} {
		if _, err := wireguardAccount(map[string]any{"publicKey": key, "allowedIPs": allowed, "keepAlive": float64(25)}); err != nil {
			t.Error(err)
		}
	}
	for name, user := range map[string]map[string]any{
		"no key":     {"allowedIPs": []any{"10.0.0.2/32"}},
		"no address": {"publicKey": key},
		"bare IP":    {"publicKey": key, "allowedIPs": []any{"10.0.0.2"}},
	} {
		if _, err := wireguardAccount(user); err == nil {
			t.Error("accepted:", name)
		}
	}
}
