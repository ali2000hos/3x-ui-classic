package sub

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mhsanaei/3x-ui/v2/database/model"
)

func TestClientPolicy(t *testing.T) {
	s := singSubscription(t)
	p := parseProfiles(`[{"name":"shared","strategy":"leastPing","localDNS":"192.0.2.53","remoteDNS":"https://dns.example.test:8443/dns-query","fakeDNS":true,"filters":["ads","malware","phishing","mining","adult","udp443"],"test":{"url":"https://probe.example.test/check","interval":90,"timeout":4},"geoSource":"metacubex","rules":[{"outboundTag":"direct","domain":["domain:example.org","geosite:ir"]},{"outboundTag":"proxy","ip":["geoip:ir","2001:db8::/32","192.0.2.1"]}]}]`)
	if len(p) != 1 {
		t.Fatal("valid policy refused")
	}
	const header = "upload=14; download=8; total=128; expire=0"
	sb, h, e := s.GetSingBox("current", "host.example", &p[0])
	if e != nil || h != header {
		t.Fatal(e, h)
	}
	singCheck(t, sb)
	m, h, e := s.GetMihomo("current", "host.example", &p[0])
	if e != nil || h != header {
		t.Fatal(e, h)
	}
	x, h, e := NewSubJsonService("", "", "", "", s.SubService).GetProfileJSON("current", "host.example", &p[0])
	if e != nil || h != header {
		t.Fatal(e, h)
	}
	for _, body := range []string{sb, m, x} {
		for _, want := range []string{"dns.example.test", "8443", "192.0.2.53", "example.org", "malware", "phishing", "cryptominers", "category-ads-all", "category-porn", "probe.example.test", "2001:db8::/32"} {
			if !strings.Contains(body, want) {
				t.Fatal("missing", want)
			}
		}
		if strings.Contains(body, "never-share") || strings.Contains(body, "server-only") {
			t.Fatal("foreign credentials exposed")
		}
	}
	for body, expectations := range map[string][]string{
		x:  {`"network": "udp"`, `"port": "443"`, `"interval": "90s"`, `"timeout": "4s"`, "geoip:ir"},
		m:  {"AND,((NETWORK,UDP),(DST-PORT,443)),REJECT", "interval: 90", "timeout: 4000", "meta/geo/geoip/ir.mrs", "Iran-clash-rules/release/ir.txt"},
		sb: {`"network": "udp"`, `"port": 443`, `"interval": "90s"`, "sing/geo/geoip/ir.srs", "Iran-sing-box-rules/rule-set/geosite-ir.srs"},
	} {
		for _, expected := range expectations {
			if !strings.Contains(body, expected) {
				t.Errorf("missing %s", expected)
			}
		}
	}
	if !strings.Contains(x, "burstObservatory") || !strings.Contains(x, "fakedns") || !strings.Contains(m, "type: url-test") || !strings.Contains(m, "fake-ip") || !strings.Contains(sb, "fakeip") {
		t.Fatal("missing group or fake DNS")
	}
	var profiles []json.RawMessage
	if err := json.Unmarshal([]byte(x), &profiles); err != nil || len(profiles) != 3 {
		t.Fatal(err, len(profiles))
	}
	if bin := os.Getenv("POLICY_XRAY_BINARY"); bin != "" {
		for _, one := range profiles {
			cmd := exec.Command(bin, "run", "-test", "-c", "stdin:")
			cmd.Stdin = strings.NewReader(string(one))
			if out, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("Xray policy: %s", out)
			}
		}
	}
	mihomoCheck(t, m)
	old, _, err := s.GetClash("current", "host.example")
	if err != nil || strings.Contains(old, "fake-ip") || strings.Contains(old, "AUTO") {
		t.Fatal("modified original profile")
	}
}

func mihomoCheck(t *testing.T, body string) {
	t.Helper()
	bin := os.Getenv("MIHOMO_BINARY")
	if bin == "" {
		return
	}
	dir := t.TempDir()
	file := filepath.Join(dir, "client.yaml")
	if err := os.WriteFile(file, []byte(body), 0600); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command(bin, "-d", dir, "-t", "-f", file).CombinedOutput(); err != nil {
		t.Fatalf("Mihomo policy: %s", out)
	}
}

func TestMihomoChainAndTUIC(t *testing.T) {
	s := singSubscription(t)
	p := parseProfiles(`[{"name":"chain","chain":"edge"},{"name":"partial","inbounds":["exit"]},{"name":"missing","chain":"missing"}]`)
	body, h, e := s.GetMihomo("current", "host.example", &p[0])
	if e != nil || !strings.Contains(body, "dialer-proxy: edge-edge") || strings.Contains(body, "- edge-edge") || h != "upload=14; download=8; total=128; expire=0" {
		t.Fatal(e, h)
	}
	mihomoCheck(t, body)
	if _, h, err := s.GetMihomo("current", "host.example", &p[1]); err != nil || h != "upload=7; download=4; total=64; expire=0" {
		t.Fatal(h, err)
	}
	if _, _, err := s.GetMihomo("current", "host.example", &p[2]); err == nil {
		t.Fatal("missing hop allowed")
	}
	in := model.Inbound{Protocol: model.TUIC, Port: 443, Settings: `{"sni":"example.com","clients":[{"email":"a","id":"bd01b06a-f7ce-4a43-8734-ad4c43c442f1","password":"testing-only"}]}`}
	proxies := s.tuicProxies(&in, model.Client{Email: "a"}, "host.example")
	if len(proxies) != 1 || proxies[0]["server"] != "host.example" {
		t.Fatal("invalid TUIC")
	}
	body, _, err := s.clashYAML(proxies, "", "", false, true, nil)
	if err != nil {
		t.Fatal(err)
	}
	mihomoCheck(t, body)
	in.Protocol = model.Trojan
	in.StreamSettings = `{"network":"ws","security":"tls","tlsSettings":{"alpn":["h2","http/1.1"]}}`
	row := s.getProxies(&in, model.Client{Email: "a", Password: "test"}, "host.example", true)
	if len(row) != 1 || strings.Join(row[0]["alpn"].([]string), ",") != "http/1.1" {
		t.Fatal("ALPN mismatch")
	}
	if s.getProxies(&in, model.Client{Email: "a", Password: "test"}, "host.example", false)[0]["alpn"] != nil {
		t.Fatal("legacy ALPN changed")
	}
	in.StreamSettings = `{"externalProxy":[{},null,{"dest":"test","port":1.5}]}`
	if got := s.getProxies(&in, model.Client{}, "host.example", true); len(got) != 0 {
		t.Fatal("malformed external endpoint")
	}
}

func TestClientPolicyValidation(t *testing.T) {
	for _, raw := range []string{`"localDNS":"bad"`, `"remoteDNS":"http://example.test/a"`, `"remoteDNS":"https://example.test/a"`, `"localDNS":"127.0.0.1","remoteDNS":"https://invalid-user@example.test/dns-query"`, `"remoteDNS":"https://192.0.2.1/dns-query?token=x"`, `"fakeDNS":true`, `"filters":["bogus"]`, `"localDNS":"192.0.2.1","dns":{"servers":["127.0.0.1"]}`} {
		if len(parseProfiles(`[{"name":"test",`+raw+`}]`)) != 0 {
			t.Fatal("accepted invalid DNS or filter")
		}
	}
	for _, raw := range []string{`"domain":["geosite:../../invalid"]`, `"domain":["a,DIRECT"]`, `"ip":["2001:db8::/200"]`, `"ip":["192.0.2.0/24"],"domain":["domain:example.test"]`} {
		ps := parseProfiles(`[{"name":"test","rules":[{"outboundTag":"direct",` + raw + `}]}]`)
		if len(ps) != 0 && ps[0].portableRules(func(string, string, string) {}) == nil {
			t.Fatal("unsafe or incompatible rule translated")
		}
	}
}

func TestPolicyLegacyIsolation(t *testing.T) {
	s := singSubscription(t)
	raw := `[{"name":"new","localDNS":"192.0.2.53"},{"name":"auto","strategy":"leastPing","filters":["malware"]},{"name":"named","explicitOnly":true,"rules":[{"outboundTag":"block","domain":["domain:example.org"]}]},{"name":"balanced","explicitOnly":true,"strategy":"leastPing"}]`
	js := NewSubJsonService("", "", "", "", s.SubService)
	before, _, err := js.GetJson("current", "host.example")
	if err != nil {
		t.Fatal(err)
	}
	js.setOptions(SubOptions{JsonProfiles: raw})
	after, _, err := js.GetJson("current", "host.example")
	if err != nil || before != after {
		t.Fatal("new settings changed legacy profile")
	}
	s.rules = "proxy-groups:\n  - name: PROXY\n    type: select\n    proxies: [DIRECT]"
	if _, _, err = s.GetMihomo("current", "host.example", &js.profiles[1]); err == nil {
		t.Fatal("custom proxy group silently replaced automatic mode")
	}
	s.rules = ""
	p := parseProfiles(`[{"name":"rr","strategy":"roundRobin","remoteDNS":"192.0.2.1"}]`)[0]
	body, _, err := s.GetMihomo("current", "host.example", &p)
	if err != nil || !strings.Contains(body, "round-robin") {
		t.Fatal("no round robin group")
	}
	mihomoCheck(t, body)
	p.Strategy = "leastLoad"
	if _, _, err = s.GetMihomo("current", "host.example", &p); err == nil {
		t.Fatal("unsupported strategy silently accepted")
	}
	p.Strategy = ""
	body, _, err = s.GetSingBox("current", "host.example", &p)
	if err != nil || !strings.Contains(body, `"default_domain_resolver": "local"`) {
		t.Fatal("remote DNS cannot bootstrap itself")
	}
	singCheck(t, body)
}

func TestProbeValidation(t *testing.T) {
	for _, raw := range []string{
		`"ech":"invalid"`, `"warp":"warp","ech":"require"`, `"geoSource":"https://bad.example"`,
		`"privateDoH":true,"remoteDNS":"192.0.2.1","localDNS":"192.0.2.53"`,
		`"test":{"url":"https://alice@example.com"}`, `"warpTest":{"url":"https://example.com/?token=secret"}`,
		`"test":{"interval":9}`, `"test":{"timeout":61}`, `"warpTest":{"interval":86401}`, `"test":{"timeout":-1}`,
		`"warpEndpoints":["example.org:443"]`, `"warp":"warp","warpEndpoints":["example.org:65536"]`,
		`"warp":"warp","warpEndpoints":["example.org:443","EXAMPLE.org:443"]`,
		`"warp":"warp","warpEndpoints":["[::1]:443"]`, `"warp":"warp","warpEndpoints":["localhost:123"]`,
		`"warp":"warp","warpEndpoints":["192.168.1.1:123"]`, `"warp":"warp","warpEndpoints":["example.org@bad.example:443"]`,
	} {
		if len(parseProfiles(`[{"name":"bad",`+raw+`}]`)) != 0 {
			t.Errorf("accepted %s", raw)
		}
	}
	ps := parseProfiles(`[{"name":"normal","test":{"url":"https://example.org","interval":10,"timeout":1}},{"name":"warp","warp":"wow","warpEndpoints":["[2001:db8::1]:443","warp.example.org:443"],"test":{"interval":20},"warpTest":{"interval":50}}]`)
	if len(ps) != 2 || !ps[0].explicitOnly() || ps[0].probe().Interval != 10 || ps[1].probe().Interval != 50 {
		t.Fatal("probe selection failed")
	}
	ps[1].WarpTest = nil
	if ps[1].probe().Interval != 20 {
		t.Fatal("WARP probe did not inherit common probe")
	}
}
