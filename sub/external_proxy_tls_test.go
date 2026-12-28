package sub

import (
	"strings"
	"testing"
)

func TestExternalProxyOwnTLS(t *testing.T) {
	proxies := []any{
		map[string]any{"forceTls": "tls", "dest": "cdn.example", "port": 443.0, "remark": "a", "sni": "front.example", "fingerprint": "firefox", "alpn": []any{"h2"}},
		map[string]any{"forceTls": "same", "dest": "1.2.3.4", "port": 443.0, "remark": "b"},
		map[string]any{"forceTls": "none", "dest": "1.2.3.4", "port": 80.0, "remark": "c", "sni": "front.example"},
	}
	params := map[string]string{"security": "tls", "sni": "origin.example"}
	links := strings.Split((&SubService{}).buildExternalProxyURLLinks(proxies, params, "tls",
		func(dest string, port int) string { return "vless://u@" + hostPort(dest, port) },
		func(ep map[string]any) string { return ep["remark"].(string) }), "\n")

	for _, want := range []string{"sni=front.example", "fp=firefox", "alpn=h2"} {
		if !strings.Contains(links[0], want) {
			t.Errorf("first link %q lacks %q", links[0], want)
		}
	}
	if !strings.Contains(links[1], "sni=origin.example") || strings.Contains(links[2], "sni=") {
		t.Errorf("entry values leaked into other links: %q", links[1:])
	}
	if params["sni"] != "origin.example" {
		t.Error("base params were changed")
	}

	base := map[string]any{"serverName": "origin.example"}
	if got := endpointTLSSettings(base, proxies[0].(map[string]any)); got["serverName"] != "front.example" || base["serverName"] != "origin.example" {
		t.Error("tls settings:", got, base)
	}
}
