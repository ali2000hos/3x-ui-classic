package service

import "testing"

func TestLocalInboundRoute(t *testing.T) {
	for _, test := range []struct{ raw, path string }{
		{`{"network":"ws","wsSettings":{"path":"ws?ed=2048"}}`, "/ws"},
		{`{"network":"httpupgrade","httpupgradeSettings":{"path":"/up/?ed=128"}}`, "/up/"},
		{`{"network":"xhttp","xhttpSettings":{"path":"stream?name=a&token=b"}}`, "/stream"},
		{`{"network":"grpc","grpcSettings":{"serviceName":"svc"}}`, "/svc/"},
		{`{"network":"grpc","grpcSettings":{"serviceName":"/api/v1/tun|multi"}}`, "/api/v1/"},
		{`{"network":"ws","wsSettings":{"path":"/ws?ed=bad"}}`, ""},
		{`{"network":"ws","wsSettings":{"acceptProxyProtocol":true}}`, ""},
		{`{"network":"ws","wsSettings":{"path":"/ws;return?ed=10"}}`, ""},
		{`{"network":"grpc","grpcSettings":{"serviceName":""}}`, ""},
		{`{"network":"xhttp","security":"reality"}`, ""},
	} {
		if got, _, _ := localInboundRoute(test.raw); got != test.path {
			t.Errorf("%s: got %q, want %q", test.raw, got, test.path)
		}
	}
}
