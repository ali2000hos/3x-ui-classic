package sub

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"os/exec"
	"strings"
	"testing"

	"github.com/mhsanaei/3x-ui/v2/database"
	"github.com/mhsanaei/3x-ui/v2/database/model"
	"github.com/mhsanaei/3x-ui/v2/web/entity"
	"github.com/xtls/xray-core/infra/conf/serial"
)

func testExportJSON(t *testing.T, s *SubJsonService, profile string) map[string]any {
	t.Helper()
	profiles := parseProfiles("[" + profile + "]")
	if len(profiles) != 1 {
		t.Fatal("bad profile")
	}
	raw, _, err := s.GetProfileJSON("s", "vpn.example", &profiles[0])
	if err != nil {
		t.Fatal(err)
	}
	var result map[string]any
	if json.Unmarshal([]byte(raw), &result) != nil {
		t.Fatal("missing or malformed export")
	}
	checkTransportXray(t, raw)
	return result
}

func checkTransportXray(t *testing.T, raw string) {
	t.Helper()
	config, err := serial.DecodeJSONConfig(strings.NewReader(raw))
	if err == nil {
		_, err = config.Build()
	}
	if err != nil {
		t.Fatal(err)
	}
	if exe := os.Getenv("XRAY_SUB_TEST_BINARY"); exe != "" {
		cmd := exec.CommandContext(t.Context(), exe, "run", "-test", "-c", "stdin:")
		cmd.Stdin = strings.NewReader(raw)
		if output, e := cmd.CombinedOutput(); e != nil {
			t.Fatalf("Xray refused test profile: %v %s", e, output)
		}
	}
}

func TestProfileChainAndFragment(t *testing.T) {
	jsonConfigs(t, plainStream, SubOptions{})
	s := NewSubJsonService("", "", "", "", NewSubService(false, "-ieo"))
	before, _, err := s.GetJson("s", "vpn.example")
	if err != nil {
		t.Fatal(err)
	}
	cfg := testExportJSON(t, s, `{"name":"r","chain":"one","fragment":{"packets":"tlshello","length":"30-70","interval":"1-3"}}`)
	if dig(cfg, "outbounds", 0, "streamSettings", "sockopt", "dialerProxy") != "first-hop" ||
		!strings.Contains(fmt.Sprint(cfg), "fragment") {
		t.Fatal("missing hop or fragment")
	}
	p := parseProfiles(`[{"name":"r","chain":"missing"}]`)[0]
	if b, _, _ := s.GetProfileJSON("s", "vpn.example", &p); b != "" {
		t.Fatal("chain bypass")
	}
	s.setOptions(SubOptions{JsonProfiles: `[{"name":"new","chain":"one","strategy":"leastPing"},{"name":"private","warp":"wow","dns":{"servers":["127.0.0.2"]}}]`})
	after, _, _ := s.GetJson("s", "vpn.example")
	if before != after {
		t.Fatal("profile affected legacy requests")
	}
	for _, p := range []string{`{"warp":"wow","chain":"one"}`, `{"warp":"invalid"}`, `{"chain":"one","inbounds":["two"]}`, `{"fragment":{"packets":"tlshello","length":"4-1","interval":"0"}}`} {
		if _, err := entity.ParseSubProfiles(`[{"name":"r",` + p[1:] + "]"); err == nil {
			t.Fatal("accepted invalid options", p)
		}
	}
}

func profileKey() string {
	var key [32]byte
	rand.Read(key[:])
	return base64.StdEncoding.EncodeToString(key[:])
}

func TestProfileWarp(t *testing.T) {
	jsonConfigs(t, plainStream, SubOptions{})
	s := NewSubJsonService("", "", "", "", NewSubService(false, "-ieo"))
	for _, remark := range []string{"profile:warp", "profile:wow"} {
		link := "wireguard://" + url.QueryEscape(profileKey()) + "@vpn.example:2408?address=172.16.0.2/32&publickey=" + url.QueryEscape(profileKey()) + "&reserved=1,2,3"
		if err := database.GetDB().Create(&model.ClientExternalLink{Email: "one", Kind: model.ExternalLinkKindLink, Value: link, Remark: remark}).Error; err != nil {
			t.Fatal(err)
		}
	}
	for _, mode := range []string{"warp", "warp-pro", "wow"} {
		profile := `{"name":"r","inbounds":["one"],"warp":"` + mode + `"}`
		cfg := testExportJSON(t, s, profile)
		if dig(cfg, "outbounds", 0, "protocol") != "wireguard" || dig(cfg, "outbounds", 0, "settings", "reserved", 1) != float64(2) {
			t.Fatal(mode)
		}
		if mode == "warp-pro" && dig(cfg, "outbounds", 0, "streamSettings", "finalmask", "udp", 0, "type") != "noise" {
			t.Fatal("missing pro mask")
		}
		if mode == "wow" && dig(cfg, "outbounds", 0, "streamSettings", "sockopt", "dialerProxy") != "first-hop" {
			t.Fatal("missing wow")
		}
		p := parseProfiles("[" + profile + "]")[0]
		if mode != "warp-pro" {
			clash := NewSubClashService(s.SubService)
			body, _, e := clash.GetMihomo("s", "vpn.example", &p)
			if e != nil {
				t.Fatal(e)
			}
			mihomoCheck(t, body)
			body, _, e = clash.GetSingBox("s", "vpn.example", &p)
			if e != nil {
				t.Fatal(e)
			}
			singCheck(t, body)
		}
		ins, e := s.SubService.exportInbounds("s", &p)
		if e != nil {
			t.Fatal(e)
		}
		rows, e := warpProxies(ins, &p)
		if e != nil || len(rows) == 0 || mode == "wow" && (len(rows) != 2 || rows[0]["private-key"] == rows[1]["private-key"]) {
			t.Fatal("missing WARP peer", e)
		}
		if files, _ := s.SubService.wireFiles("s", "vpn.example", &p); len(files) > 0 {
			t.Fatal("reserved bytes silently lost")
		}
		p.WarpEndpoints = []string{"192.0.2.1:1234", "[2001:db8::1]:2345"}
		p.Strategy = "leastPing"
		p.WarpTest = &entity.SubProbe{URL: "https://example.com/check", Interval: 3600}
		body, _, err := s.GetProfileJSON("s", "vpn.example", &p)
		var configs []json.RawMessage
		if err != nil || json.Unmarshal([]byte(body), &configs) != nil || len(configs) != 3 || !strings.Contains(string(configs[0]), "example.com/check") || !strings.Contains(string(configs[2]), "[2001:db8::1]:2345") {
			t.Fatal(mode, "missing balanced endpoints", err)
		}
		for _, raw := range configs {
			checkTransportXray(t, string(raw))
		}
		if mode == "wow" && strings.Count(string(configs[0]), "first-hop") != 3 {
			t.Fatal("WoW lost shared entry")
		}
		clash := NewSubClashService(s.SubService)
		body, _, err = clash.GetMihomo("s", "vpn.example", &p)
		if err != nil || !strings.Contains(body, "example.com/check") || !strings.Contains(body, "2001:db8::1") || (mode == "warp-pro") != (strings.Count(body, "amnezia-wg-option:") == 2) {
			t.Fatal(mode, "bad native WARP group", err)
		}
		mihomoCheck(t, body)
		body, _, err = clash.GetSingBox("s", "vpn.example", &p)
		if mode == "warp-pro" {
			if err == nil || body != "" {
				t.Fatal("sing-box silently removed WARP Pro")
			}
		} else {
			if err != nil || !strings.Contains(body, "example.com/check") || !strings.Contains(body, "2001:db8::1") {
				t.Fatal(mode, "bad sing-box WARP group", err)
			}
			singCheck(t, body)
		}
		p.Inbounds = []string{"two"}
		if b, _, _ := s.GetProfileJSON("s", "vpn.example", &p); b != "" {
			t.Fatal("foreign WARP key")
		}
	}
}

func TestWireFilesAreScoped(t *testing.T) {
	jsonConfigs(t, plainStream, SubOptions{})
	server, peer, other := profileKey(), profileKey(), profileKey()
	for _, protocol := range []model.Protocol{model.WireGuard, model.AmneziaWG} {
		clients := []model.Client{
			{Email: "peer", PrivateKey: peer, AllowedIPs: []string{"10.0.0.2/32"}, Enable: true, SubID: "s"},
			{Email: "other", PrivateKey: other, AllowedIPs: []string{"10.0.0.3/32"}, Enable: true, SubID: "other"},
			{Email: "inactive", PrivateKey: other, AllowedIPs: []string{"10.0.0.4/32"}, Enable: false, SubID: "s"},
		}
		cfg, _ := json.Marshal(map[string]any{"secretKey": server, "server": map[string]any{"privateKey": server, "publicKey": profileKey()}, "clients": clients})
		in := &model.Inbound{UserId: 1, Tag: string(protocol), Enable: true, Port: 51820, Remark: "../attack", Protocol: protocol, Settings: string(cfg)}
		if err := database.GetDB().Create(in).Error; err != nil {
			t.Fatal(err)
		}
	}
	s := NewSubService(false, "-ieo")
	files, err := s.wireFiles("s", "vpn.example", nil)
	if err != nil || len(files) != 2 {
		t.Fatal(len(files), err)
	}
	for name, b := range files {
		content := string(b)
		if !strings.HasSuffix(name, ".conf") || strings.Contains(name, "/") || strings.Contains(content, server) || strings.Contains(content, other) || !strings.Contains(content, peer) || !strings.Contains(content, "Endpoint = vpn.example:51820") || strings.Contains(content, "Jc =") != strings.HasPrefix(name, "awg-") {
			t.Fatal("unsafe or malformed wire profile")
		}
	}
	if bad, _ := s.wireFiles("s", "example.org\nPostUp = x", nil); len(bad) != 0 {
		t.Fatal("injected command")
	}
	db := database.GetDB()
	for _, path := range []string{"$.clients[0].clientAllowedIPs", "$.clients[0].privateKey", "$.clients[0].preSharedKey", "$.clients[0].allowedIPs[0]", "$.server.primaryDns", "$.server.secondaryDns", "$.server.publicKey", "$.server.i1", "$.server.h1", "$.server.clientAllowedIPs"} {
		var in model.Inbound
		if err := db.Where("protocol=?", model.AmneziaWG).First(&in).Error; err != nil {
			t.Fatal(err)
		}
		if err := db.Exec("UPDATE inbounds SET settings=json_set(settings,?,?) WHERE id=?", path, "bad\r\nPostUp = x", in.Id).Error; err != nil {
			t.Fatal(err)
		}
		if files, err := s.wireFiles("s", "vpn.example", nil); err != nil || len(files) != 1 || len(files["wg-1.conf"]) == 0 {
			t.Fatal("injected file", path, err)
		}
		if err := db.Exec("UPDATE inbounds SET settings=? WHERE id=?", in.Settings, in.Id).Error; err != nil {
			t.Fatal(err)
		}
	}
}

func TestProfileLinkIsolation(t *testing.T) {
	s := NewSubJsonService("", "", "", "", NewSubService(false, "-ieo"))
	if data, _ := json.Marshal(s.streamData(`{"security":"none","realitySettings":{"privateKey":"never-export"},"tlsSettings":{"certificates":[{"key":"never-export"}]}}`)); strings.Contains(string(data), "never-export") {
		t.Fatal("old server TLS settings leaked")
	}
	jsonConfigs(t, plainStream, SubOptions{})
	key := profileKey()
	link := "wireguard://" + url.QueryEscape(key) + "@vpn.example:2408?address=172.16.0.2/32&publickey=" + url.QueryEscape(profileKey())
	for _, suffix := range []string{"&reserved=999,0,1", "&address=1.2.3.4", "&reserved=0,0", "&reserved=%0D%0A"} {
		if _, ok := parseWarpPeer(link + suffix); ok {
			t.Fatal("malformed WARP assignment")
		}
	}
	r := model.ClientExternalLink{Email: "one", Kind: model.ExternalLinkKindLink, Value: link, Remark: "profile:warp"}
	if e := database.GetDB().Create(&r).Error; e != nil {
		t.Fatal(e)
	}
	if links := s.SubService.externalLinks([]string{"one"}); len(links) > 0 {
		t.Fatal("reserved credentials in ordinary links")
	}
	for _, mode := range []string{"warp", "warp-pro"} {
		p := parseProfiles(`[{"name":"r","warp":"` + mode + `"}]`)[0]
		files, e := s.SubService.wireFiles("s", "vpn.example", &p)
		if e != nil || len(files) != 1 {
			t.Fatal("export failed", e)
		}
		p.WarpEndpoints = []string{"192.0.2.1:1234", "[2001:db8::1]:2345"}
		files, e = s.SubService.wireFiles("s", "vpn.example", &p)
		if e != nil || len(files) != 2 {
			t.Fatal("missing standalone endpoint alternatives", e)
		}
		for _, raw := range files {
			if strings.Contains(string(raw), "vpn.example") || !strings.Contains(string(raw), key) || strings.Contains(string(raw), "Jc =") != (mode == "warp-pro") {
				t.Fatal("invalid WG file")
			}
		}
	}
}

func TestNativeECHFragment(t *testing.T) {
	s := singSubscription(t)
	x := NewSubJsonService("", "", "", "", s.SubService)
	const public = "AF7+DQBaAAAgACBNAlip3CADs4lOH1hEtRlY48oc13N6doMEV2mXZW8qNQAkAAEAAQABAAIAAQADAAIAAQACAAIAAgADAAMAAQADAAIAAwADAAtleGFtcGxlLm9yZwAA"
	set := func(value string) {
		stream := `{"network":"ws","wsSettings":{"path":"/ws"},"security":"tls","tlsSettings":{"serverName":"example.org","echServerKeys":"never-share","settings":{"echConfigList":"` + value + `"}}}`
		if err := database.GetDB().Model(&model.Inbound{}).Where("remark=?", "edge").Update("stream_settings", stream).Error; err != nil {
			t.Fatal(err)
		}
	}
	set("")
	legacy, _, _ := s.GetClash("current", "host.example")
	set(public)
	opts := parseProfiles(`[{"name":"tls","ech":"require"},{"name":"skip","ech":"off"},{"name":"split","ech":"require","fragment":{"packets":"tlshello","length":"30-70","interval":"1-3"}}]`)
	if len(opts) != 3 {
		t.Fatal("failed profile decode")
	}
	for i, fn := range []func(string, string, *subProfile) (string, string, error){s.GetSingBox, s.GetMihomo, x.GetProfileJSON} {
		var omitted int
		opts[0].report = func(proto string, idx int, reason string) {
			if proto == "vless" && strings.Contains(reason, "ECH") {
				omitted = idx
			}
		}
		body, _, err := fn("current", "host.example", &opts[0])
		if err != nil || !strings.Contains(body, []string{"ECH CONFIGS", public, public}[i]) || strings.Contains(body, "exit-exit") || strings.Contains(body, "never-share") || omitted != 2 {
			t.Fatal(i, "bad required ECH", omitted, err)
		}
		[]func(*testing.T, string){singCheck, mihomoCheck, checkTransportXray}[i](t, body)
		body, _, err = fn("current", "host.example", &opts[1])
		if err != nil || strings.Contains(body, public) || strings.Contains(body, "ECH CONFIGS") || !strings.Contains(body, "exit-exit") {
			t.Fatal(i, "failed to disable ECH", err)
		}
	}
	body, _, err := s.GetSingBox("current", "host.example", &opts[2])
	if err != nil || !strings.Contains(body, `"record_fragment": true`) {
		t.Fatal("missing record fragmentation", err)
	}
	singCheck(t, body)
	if body, _, err = s.GetMihomo("current", "host.example", &opts[2]); err == nil || body != "" {
		t.Fatal("unsupported fragmentation ignored")
	}
	if body, _, _ := s.GetClash("current", "host.example"); body != legacy {
		t.Fatal("legacy Clash changed")
	}
	set("lookup.example+udp://1.1.1.1")
	if body, _, _ := s.GetSingBox("current", "host.example", &opts[0]); body != "" {
		t.Fatal("ECH resolver silently replaced")
	}
	opts[0].LocalDNS = "1.1.1.1"
	for i, fn := range []func(string, string, *subProfile) (string, string, error){s.GetSingBox, s.GetMihomo} {
		body, _, err := fn("current", "host.example", &opts[0])
		if err != nil || !strings.Contains(body, "lookup.example") {
			t.Fatal(i, "missing dynamic ECH", err)
		}
		[]func(*testing.T, string){singCheck, mihomoCheck}[i](t, body)
	}
	set("broken")
	for _, fn := range []func(string, string, *subProfile) (string, string, error){s.GetSingBox, s.GetMihomo, x.GetProfileJSON} {
		if body, _, _ := fn("current", "host.example", &opts[0]); body != "" {
			t.Fatal("invalid ECH returned")
		}
	}
}
