package sub

import (
	"net/url"
	"strings"
	"testing"
)

func TestShareTLSExtras(t *testing.T) {
	pin := strings.Repeat("ab", 32)
	stream := unmarshalStreamSettings(`{"tlsSettings":{"cipherSuites":"TLS_AES_128_GCM_SHA256","settings":{"fingerprint":"","pinnedPeerCertSha256":"` +
		strings.ToUpper(pin) + `, nonsense"}}}`)
	params := map[string]string{}
	applyShareTLSParams(stream, params)
	if params["pcs"] != pin || params["cs"] != "TLS_AES_128_GCM_SHA256" || params["fp"] != "unsafe" {
		t.Fatalf("params %v", params)
	}
	obj := map[string]any{}
	applyVmessTLSParams(stream, obj)
	if obj["pcs"] != pin || obj["fp"] != "unsafe" {
		t.Fatalf("vmess %v", obj)
	}

	// TLS turned off by an external proxy drops them
	off, err := url.Parse(buildLinkWithParamsAndSecurity("vless://u@h:1", params, "r", "none", true))
	if err != nil || off.Query().Has("pcs") || off.Query().Has("cs") {
		t.Fatalf("link %v %v", off, err)
	}
	if clone := cloneVmessShareObj(obj, "none"); clone["pcs"] != nil || clone["cs"] != nil {
		t.Fatalf("vmess clone %v", clone)
	}

	// base64 entries of a list, as upstream 3.x stored them
	listed := unmarshalStreamSettings(`{"settings":{"pinnedPeerCertSha256":["q6urq6urq6urq6urq6urq6urq6urq6urq6urq6urq6s="]}}`)
	if got := certPins(listed); got != pin {
		t.Fatalf("base64 pin %q", got)
	}

	client := map[string]any{"fingerprint": ""}
	addClientTLSExtras(stream["tlsSettings"].(map[string]any), client)
	if client["pinnedPeerCertSha256"] != pin || client["fingerprint"] != "unsafe" {
		t.Fatalf("json %v", client)
	}
}

func TestHysteriaHopPorts(t *testing.T) {
	for raw, want := range map[string]string{
		`{}`: "",
		`{"finalmask":{"quicParams":{"udpHop":{"ports":" 20000-50000 "}}}}`:               "20000-50000",
		`{"finalmask":{"udp":[{"type":"udphop","settings":{"remotePorts":"443,8443"}}]}}`: "443,8443",
	} {
		if got := hysteriaHopPorts(unmarshalStreamSettings(raw)); got != want {
			t.Errorf("%s: got %q want %q", raw, got, want)
		}
	}
}

func TestShareECH(t *testing.T) {
	stream := unmarshalStreamSettings(`{"security":"tls","tlsSettings":{"settings":{"echConfigList":"udp://1.1.1.1"}}}`)
	params := map[string]string{}
	applyShareTLSParams(stream, params)
	obj := map[string]any{}
	applyVmessTLSParams(stream, obj)
	if params["ech"] != "udp://1.1.1.1" || obj["ech"] != "udp://1.1.1.1" {
		t.Fatalf("params %v obj %v", params, obj)
	}

	// an external proxy's own value replaces it; "none" drops it
	links := (&SubService{}).buildExternalProxyURLLinks(
		[]any{
			map[string]any{"forceTls": "same", "dest": "a", "port": 1.0, "echConfigList": "own"},
			map[string]any{"forceTls": "none", "dest": "b", "port": 2.0, "echConfigList": "own"},
			map[string]any{"forceTls": "same", "dest": "c", "port": 3.0},
		},
		params, "tls",
		func(dest string, port int) string { return "vless://u@" + hostPort(dest, port) },
		func(map[string]any) string { return "r" },
	)
	var got []string
	for _, link := range strings.Split(links, "\n") {
		u, err := url.Parse(link)
		if err != nil {
			t.Fatal(err)
		}
		got = append(got, u.Query().Get("ech"))
	}
	if strings.Join(got, "|") != "own||udp://1.1.1.1" {
		t.Fatalf("ech %v", got)
	}

	if out := withProxyECH(stream, map[string]any{"echConfigList": "own"}); out["tlsSettings"].(map[string]any)["echConfigList"] != "own" {
		t.Fatalf("json %v", out)
	}
	if stream["tlsSettings"].(map[string]any)["echConfigList"] != nil {
		t.Fatal("the shared stream was changed")
	}
}
