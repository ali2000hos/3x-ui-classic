package sub

import (
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"strings"
	"testing"

	"github.com/mhsanaei/3x-ui/v2/database"
	"github.com/mhsanaei/3x-ui/v2/database/model"
)

func TestSingServerSubscription(t *testing.T) {
	testDB(t)
	e := testEngine(SubOptions{})
	for _, kind := range []string{"vless", "vmess", "trojan", "anytls", "tuic", "hysteria2", "shadowsocks"} {
		settings := `{"clients":[{"email":"b","id":"` + testUUID + `","password":"one-example-only","security":"auto","subId":"s","enable":true}],"config":{"inbounds":[{"type":"` + kind + `","method":"aes-128-gcm","tls":{"enabled":true,"server_name":"edge.example.org","key_path":"private-server-key"}}],"outbounds":[{"password":"secret-outbound"}]}}`
		if kind == "shadowsocks" {
			settings = strings.Replace(settings, `"tls":{"enabled":true`, `"tls":{"enabled":false`, 1)
		}
		db := database.GetDB()
		if e := db.Model(&model.Inbound{}).Where("port=?", 2001).Updates(map[string]any{"settings": settings, "protocol": model.SingBox}).Error; e != nil {
			t.Fatal(e)
		}
		for _, format := range []string{"links", "sing-box", "mihomo", "xray"} {
			w := get(e, "/sub/s?export="+format)
			body := w.Body.String()
			if w.Code != 200 || strings.Contains(body, "private-server-key") || strings.Contains(body, "secret-outbound") {
				t.Fatal(kind, format, w.Code)
			}
			if format == "mihomo" && kind == "tuic" && !strings.Contains(body, "alpn: []") {
				t.Error("Mihomo offers h3 to a TUIC server without ALPN")
			}
			if format == "xray" && (kind == "anytls" || kind == "tuic" || kind == "hysteria2") {
				continue
			}
			if format == "links" && kind == "vmess" {
				if strings.Count(body, "vmess://") != 2 {
					t.Fatal("missing VMess")
				}
				continue
			}
			if !strings.Contains(body, "2001") {
				t.Errorf("missing %s %s", kind, format)
			}
		}
	}
}

func TestSingServerExtended(t *testing.T) {
	testDB(t)
	e := testEngine(SubOptions{})
	const tls = `"tls":{"enabled":true,"server_name":"edge.example.org"}`
	for _, tc := range []struct {
		name, extra string
		link, clash bool
	}{
		{"socks", `"type":"socks"`, true, true},
		{"mixed", `"type":"mixed"`, true, true},
		{"http", `"type":"http",` + tls, false, true},
		{"snell5", `"type":"snell","version":5,"psk":"example-fixture"`, false, false},
		{"snell6", `"type":"snell","version":6,"psk":"example-fixture"`, false, false},
		{"shadowtls", `"type":"shadowtls","version":3,"handshake":{"server":"example.com","server_port":443}`, false, false},
		{"naive", `"type":"naive",` + tls, true, false},
		{"hysteria", `"type":"hysteria","up_mbps":15,"down_mbps":25,"obfs":"hello",` + tls, true, true},
		{"salamander", `"type":"hysteria2","obfs":{"type":"salamander","password":"dummy"},"realm":{"token":"server-only"},` + tls, true, true},
		{"gecko", `"type":"hysteria2","obfs":{"type":"gecko","password":"dummy"},` + tls, false, false},
		{"reality", `"type":"vless","tls":{"enabled":true,"reality":{"enabled":true,"private_key":"` + base64.RawURLEncoding.EncodeToString(make([]byte, 32)) + `","short_id":"1234","handshake":{"server":"example.com"}}}`, true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			settings := `{"clients":[{"email":"b","id":"` + testUUID + `","password":"example-client-pass","subId":"s","enable":true}],"config":{"inbounds":[{` + tc.extra + `}]}}`
			if err := database.GetDB().Model(&model.Inbound{}).Where("port=?", 2001).Updates(map[string]any{"settings": settings, "protocol": model.SingBox}).Error; err != nil {
				t.Fatal(err)
			}
			switch tc.name {
			case "socks", "mixed", "http", "salamander", "reality":
				x := NewSubJsonService("", "", "", "", NewSubService(false, "-ieo"))
				cfg := testExportJSON(t, x, `{"name":"only","inbounds":["vless"]}`)
				raw, _ := json.Marshal(cfg)
				if !strings.Contains(string(raw), "2001") || strings.Contains(string(raw), "server-only") {
					t.Fatal("missing server or included private data")
				}
			}
			if tc.name == "shadowtls" {
				p := parseProfiles(`[{"name":"chain","chain":"vless"}]`)[0]
				body, _, err := NewSubClashService(NewSubService(false, "-ieo")).GetSingBox("s", "example.org", &p)
				if err != nil || !strings.Contains(body, "shadowtls") || !strings.Contains(body, "detour") {
					t.Fatal("missing chain", err)
				}
				singCheck(t, body)
			}
			for f, want := range map[string]bool{"sing-box": tc.name != "shadowtls", "links": tc.link, "mihomo": tc.clash} {
				w := get(e, "/sub/s?export="+f)
				body := w.Body.String()
				if w.Code != 200 || strings.Contains(body, "2001") != want || strings.Contains(body, "server-only") || strings.Contains(body, "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA") {
					t.Errorf("unexpected %s (%d): %s", f, w.Code, body)
					continue
				}
				if f == "sing-box" {
					singCheck(t, body)
				}
				if f == "mihomo" {
					mihomoCheck(t, body)
				}
				if f == "links" && want {
					for _, line := range strings.Split(body, "\n") {
						if strings.Contains(line, "2001") {
							draft, err := importSingOutbounds(line)
							if err != nil {
								t.Error("parse own link", err)
								continue
							}
							singCheck(t, `{"outbounds":`+draft+`}`)
						}
					}
				}
			}
		})
	}
}

func TestSingClientECH(t *testing.T) {
	const public = "AF7+DQBaAAAgACBNAlip3CADs4lOH1hEtRlY48oc13N6doMEV2mXZW8qNQAkAAEAAQABAAIAAQADAAIAAQACAAIAAgADAAMAAQADAAIAAwADAAtleGFtcGxlLm9yZwAA"
	b, _ := base64.StdEncoding.DecodeString(public)
	keys := string(pem.EncodeToMemory(&pem.Block{Type: "ECH KEYS", Bytes: append([]byte("\x00\x06SECRET"), b...)}))
	if singClientECH(keys) != public || singClientECH("bogus") != "" {
		t.Fatal("public config extraction")
	}
	raw, _ := json.Marshal(keys)
	in := model.Inbound{Settings: `{"config":{"inbounds":[{"type":"vless","tls":{"enabled":true,"ech":{"enabled":true,"key":` + string(raw) + `}}}]}}`}
	projected, _ := singPublic(&in, model.Client{})
	if projected == nil || !strings.Contains(projected.StreamSettings, public) || strings.Contains(projected.StreamSettings, "SECRET") {
		t.Fatal("ECH projection")
	}
}

func TestSingClientTemplate(t *testing.T) {
	jsonConfigs(t, plainStream, SubOptions{})
	s := NewSubService(false, "-ieo")
	const profile = `{"name":"local","inbounds":["one"],"template":{"mixedPort":2098,"logLevel":"warn"}}`
	x := testExportJSON(t, NewSubJsonService("", "", "", "", s), profile)
	if dig(x, "inbounds", 0, "port") != float64(2098) || dig(x, "log", "loglevel") != "warning" {
		t.Fatal("template not applied")
	}
	p := parseProfiles("[" + profile + "]")[0]
	conflict := parseProfiles(`[{"name":"conflict","template":{"mixedPort":10809}}]`)[0]
	if _, _, err := NewSubJsonService("", "", "", "", s).GetProfileJSON("s", "example.org", &conflict); err == nil {
		t.Fatal("mixed port conflict")
	}
	clash := NewSubClashService(s)
	for i, f := range []func(string, string, *subProfile) (string, string, error){clash.GetSingBox, clash.GetMihomo} {
		body, _, err := f("s", "example.org", &p)
		if err != nil || !strings.Contains(body, "2098") || strings.Contains(body, "2001") {
			t.Fatal("template scope", i, err)
		}
		[]func(*testing.T, string){singCheck, mihomoCheck}[i](t, body)
	}
	for _, cfg := range []string{`{"mixedPort":80}`, `{"logLevel":"debug"}`} {
		if len(parseProfiles(`[{"name":"unsafe","template":`+cfg+`}]`)) != 0 {
			t.Fatal("accepted invalid template")
		}
	}
}
