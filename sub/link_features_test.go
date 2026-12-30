package sub

import (
	"encoding/base64"
	"encoding/json"
	"net/url"
	"strings"
	"testing"

	"github.com/mhsanaei/3x-ui/v2/database/model"
)

func featureLink(t *testing.T, protocol model.Protocol, stream string) []string {
	t.Helper()
	inbound := &model.Inbound{Protocol: protocol, Port: 443, Listen: "example.com",
		Settings:       `{"version":2,"method":"chacha20-ietf-poly1305","password":"p","clients":[{"email":"a","id":"id","password":"p","auth":"au"}]}`,
		StreamSettings: stream}
	return strings.Split((&SubService{remarkModel: "-ieo"}).getLink(inbound, "a"), "\n")
}

func linkValues(t *testing.T, link string) map[string]string {
	t.Helper()
	out := map[string]string{}
	if body, ok := strings.CutPrefix(link, "vmess://"); ok {
		raw, err := base64.StdEncoding.DecodeString(body)
		if err != nil {
			t.Fatal(err)
		}
		var obj map[string]any
		if err := json.Unmarshal(raw, &obj); err != nil {
			t.Fatal(err)
		}
		for k, v := range obj {
			s, ok := v.(string)
			if !ok {
				b, _ := json.Marshal(v)
				s = string(b)
			}
			out[k] = s
		}
		return out
	}
	u, err := url.Parse(link)
	if err != nil {
		t.Fatal(err)
	}
	for k := range u.Query() {
		out[k] = u.Query().Get(k)
	}
	return out
}

var testPin = strings.Repeat("ab", 32)

// pcs/vcn (pinSHA256 for Hysteria) follow the inbound's TLS, and are dropped for an
// external proxy with TLS off or with a server name of its own.
func TestLinksCarryCertChecks(t *testing.T) {
	stream := `{"network":"tcp","tcpSettings":{},"security":"tls","tlsSettings":{"serverName":"origin.example",
		"settings":{"pinnedPeerCertSha256":["` + testPin + `"],"verifyPeerCertByName":"name.example"}},
		"externalProxy":[{"forceTls":"same","dest":"a","port":1,"remark":""},
		{"forceTls":"same","dest":"b","port":2,"remark":"","sni":"front.example","fingerprint":"firefox","alpn":["h2"]},
		{"forceTls":"none","dest":"c","port":3,"remark":""}]}`
	for protocol, pinKey := range map[model.Protocol]string{
		model.VMESS: "pcs", model.VLESS: "pcs", model.Trojan: "pcs", model.Shadowsocks: "pcs", model.Hysteria: "pinSHA256",
	} {
		links := featureLink(t, protocol, stream)
		if len(links) != 3 {
			t.Fatalf("%s: %q", protocol, links)
		}
		own := linkValues(t, links[0])
		if own[pinKey] != testPin || own["vcn"] != "name.example" {
			t.Errorf("%s: %v", protocol, own)
		}
		front := linkValues(t, links[1])
		if front["sni"] != "front.example" || front["fp"] != "firefox" || front["alpn"] != "h2" || front[pinKey] != "" || front["vcn"] != "" {
			t.Errorf("%s with its own name: %v", protocol, front)
		}
		// Hysteria has no plain variant
		if off := linkValues(t, links[2]); protocol != model.Hysteria && (off[pinKey] != "" || off["vcn"] != "") {
			t.Errorf("%s without TLS: %v", protocol, off)
		}
	}
}

func TestLinksCarryXhttpClientSettings(t *testing.T) {
	stream := `{"network":"xhttp","security":"none","xhttpSettings":{"path":"/p","mode":"auto",
		"xmux":{"maxConnections":3},"downloadSettings":{"address":"down.example","port":8443}}}`
	for _, protocol := range []model.Protocol{model.VLESS, model.Trojan, model.Shadowsocks} {
		extra := linkValues(t, featureLink(t, protocol, stream)[0])["extra"]
		if !strings.Contains(extra, `"maxConnections":3`) || !strings.Contains(extra, `"address":"down.example"`) {
			t.Errorf("%s: %q", protocol, extra)
		}
	}
	vmess := linkValues(t, featureLink(t, model.VMESS, stream)[0])
	if !strings.Contains(vmess["xmux"], "maxConnections") || !strings.Contains(vmess["downloadSettings"], "down.example") {
		t.Error("vmess:", vmess)
	}
	opts := xhttpClashOpts(unmarshalStreamSettings(stream)["xhttpSettings"].(map[string]any))
	if opts["reuse-settings"] == nil || opts["download-settings"] == nil {
		t.Error("clash:", opts)
	}
}

func TestNoLinkForXdrive(t *testing.T) {
	for _, protocol := range []model.Protocol{model.VLESS, model.VMESS} {
		if links := featureLink(t, protocol, `{"network":"xdrive","security":"none","xdriveSettings":{}}`); links[0] != "" {
			t.Error(links)
		}
	}
}

func TestHysteriaLinkGecko(t *testing.T) {
	link := featureLink(t, model.Hysteria, `{"network":"hysteria","security":"tls","tlsSettings":{},
		"finalmask":{"udp":[{"type":"salamander","settings":{"password":"pw","packetSize":"512-1200"}}]}}`)[0]
	got := linkValues(t, link)
	if got["obfs"] != "gecko" || got["obfs-password"] != "pw" || got["minPacketSize"] != "512" || got["maxPacketSize"] != "1200" {
		t.Error(got)
	}
}

// One external proxy's TLS values and ECH stay with its own JSON config.
func TestJsonEndpointTLSStaysWithItsEntry(t *testing.T) {
	inbound := &model.Inbound{Protocol: model.VLESS, Port: 443, StreamSettings: `{"network":"tcp","tcpSettings":{},"security":"tls",
		"tlsSettings":{"serverName":"origin.example","settings":{"pinnedPeerCertSha256":"` + testPin + `","verifyPeerCertByName":"name.example"}},
		"externalProxy":[{"forceTls":"same","dest":"a","port":1,"remark":"","sni":"front.example","echConfigList":"ech-a"},
		{"forceTls":"same","dest":"b","port":2,"remark":""}]}`}
	s := NewSubJsonService("", "", "", "", &SubService{remarkModel: "-ieo"})
	configs := s.getConfig(inbound, model.Client{Email: "a", ID: "id"}, "host")
	if len(configs) != 2 {
		t.Fatal(len(configs))
	}
	first, second := string(configs[0]), string(configs[1])
	if !strings.Contains(first, "front.example") || !strings.Contains(first, "ech-a") || strings.Contains(first, testPin) || strings.Contains(first, "name.example") {
		t.Error(first)
	}
	if !strings.Contains(second, "origin.example") || !strings.Contains(second, testPin) || !strings.Contains(second, "name.example") || strings.Contains(second, "ech-a") {
		t.Error(second)
	}
}

func TestSplitHTTPFormats(t *testing.T) {
	const stream = `{"network":"splithttp","security":"tls","tlsSettings":{"serverName":"up.example"},"splithttpSettings":{"path":"/test","mode":"packet-up","extra":{"downloadSettings":{"address":"down.example","port":8443,"security":"tls","tlsSettings":{"serverName":"down.example","alpn":["h2"]}}}}}`
	cfg := jsonConfigs(t, stream, SubOptions{})[0]
	if dig(cfg, "outbounds", 0, "streamSettings", "xhttpSettings", "downloadSettings", "xhttpSettings", "path") != "/test" {
		t.Fatal("missing XHTTP download path")
	}
	raw, _ := json.Marshal(cfg)
	checkTransportXray(t, string(raw))
	proxy := NewSubClashService(NewSubService(false, "-ieo"))
	yaml, _, err := proxy.GetMihomo("s", "up.example", nil)
	if err != nil || !strings.Contains(yaml, "download-settings") || !strings.Contains(yaml, "down.example") {
		t.Fatal("missing Mihomo download", err)
	}
	mihomoCheck(t, yaml)
	report := ""
	profile := subProfile{report: func(_ string, _ int, reason string) { report = reason }}
	body, _, _ := proxy.GetSingBox("s", "up.example", &profile)
	if body != "" || !strings.Contains(report, "XHTTP") {
		t.Fatal("unreported XHTTP omission", report)
	}
	bad := strings.Replace(stream, `"alpn":["h2"]`, `"certificates":[{"key":"never-export"}]`, 1)
	if link := featureLink(t, model.VLESS, bad)[0]; link != "" {
		t.Fatal("server data in split link")
	}
	if (&SubJsonService{}).streamData(bad) != nil {
		t.Fatal("server data in split JSON")
	}
}
