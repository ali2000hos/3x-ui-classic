package controller

import (
	"net/http/httptest"
	"testing"
)

func TestSameSchemeHostPort(t *testing.T) {
	for _, test := range []struct {
		url, origin, proto, forwardedHost string
		want                              bool
	}{
		{url: "http://h:2053/ws", origin: "http://h:2053", want: true},
		{url: "http://h:2053/ws", origin: "", want: true},
		{url: "http://h:2053/ws", origin: "http://h:8080"},
		{url: "https://h:2053/ws", origin: "http://h:2053"},
		{url: "https://h/ws", origin: "https://h:443", want: true},
		{url: "http://inner:2053/ws", origin: "https://h", proto: "https", forwardedHost: "h", want: true},
		{url: "http://h/ws", origin: "https://h", want: false},
		{url: "http://h/ws", origin: "null"},
	} {
		r := httptest.NewRequest("GET", test.url, nil)
		r.Header.Set("Origin", test.origin)
		r.Header.Set("X-Forwarded-Proto", test.proto)
		r.Header.Set("X-Forwarded-Host", test.forwardedHost)
		if got := sameSchemeHostPort(r); got != test.want {
			t.Error(test, got)
		}
	}
}
