package sub

import (
	"encoding/json"
	"strings"
	"testing"

	yaml "github.com/goccy/go-yaml"
	"github.com/mhsanaei/3x-ui/v2/web/entity"
)

func TestClientTemplateListeners(t *testing.T) {
	jsonConfigs(t, plainStream, SubOptions{})
	s := NewSubService(false, "-ieo")
	x := NewSubJsonService("", "", "", "", s)
	before, _ := json.Marshal(x.configJson)
	const raw = `{"name":"only","inbounds":["one"],"template":{"mixedPort":10809,"httpPort":2191,"socksPort":2192,"sniffing":"on","keepAlive":30,"connIdle":45,"tcpConcurrent":true,"unifiedDelay":false}}`
	cfg := testExportJSON(t, x, raw)
	if dig(cfg, "policy", "levels", "8", "connIdle") != float64(45) || dig(cfg, "inbounds", 1, "port") != float64(2191) || dig(cfg, "inbounds", 2, "sniffing", "enabled") != true {
		t.Fatal("missing Xray preferences")
	}
	for i := range 3 {
		if dig(cfg, "inbounds", i, "listen") != "127.0.0.1" {
			t.Fatal("non-local Xray listener")
		}
	}
	after, _ := json.Marshal(x.configJson)
	if string(before) != string(after) {
		t.Fatal("mutated default template")
	}
	clash := NewSubClashService(s)
	p := parseProfiles("[" + raw + "]")[0]
	sb, _, e := clash.GetSingBox("s", "example.org", &p)
	if e != nil || strings.Contains(sb, "2001") {
		t.Fatal("sing-box scope", e)
	}
	singCheck(t, sb)
	var c map[string]any
	if json.Unmarshal([]byte(sb), &c) != nil || dig(c, "route", "rules", 0, "action") != "sniff" {
		t.Fatal("missing sniff rule")
	}
	for i := range 3 {
		if dig(c, "inbounds", i, "listen") != "127.0.0.1" || dig(c, "inbounds", i, "tcp_keep_alive") != "30s" {
			t.Fatal("invalid sing-box listener")
		}
	}
	clash.rules = "allow-lan: true\nunified-delay: true\nsniffer:\n  skip-domain: [example.org]"
	body, _, e := clash.GetMihomo("s", "example.org", &p)
	if e != nil || strings.Contains(body, "2001") {
		t.Fatal("Mihomo scope", e)
	}
	mihomoCheck(t, body)
	var m map[string]any
	if yaml.Unmarshal([]byte(body), &m) != nil || m["allow-lan"] != false || m["tcp-concurrent"] != true || m["unified-delay"] != false || !strings.Contains(body, "skip-domain") || importPort(m["port"]) != 2191 || importPort(m["socks-port"]) != 2192 || importPort(m["keep-alive-idle"]) != 30 {
		t.Fatal("bad Mihomo template")
	}
	conflict := parseProfiles(`[{"name":"collision","template":{"httpPort":2080}}]`)[0]
	if _, _, e = clash.GetSingBox("s", "example.org", &conflict); e == nil {
		t.Fatal("sing-box port collision")
	}
	clash.rules = "mixed-port: 2080"
	if _, _, e = clash.GetMihomo("s", "example.org", &conflict); e == nil {
		t.Fatal("Mihomo port collision")
	}
	for _, options := range []string{`"httpPort":443`, `"socksPort":65536`, `"socksPort":1024,"mixedPort":1024`, `"sniffing":"secret-value"`, `"connIdle":9`, `"keepAlive":3601`, `"proxies":[{"password":"secret-value"}]`, `"secret-value":true`, `"unifiedDelay":"secret-value"`} {
		if _, err := entity.ParseSubProfiles(`[{"name":"unsafe","template":{` + options + `}}]`); err == nil || strings.Contains(err.Error(), "secret-value") {
			t.Fatal("unsafe template accepted or exposed")
		}
	}
}
