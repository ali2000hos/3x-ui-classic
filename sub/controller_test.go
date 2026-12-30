package sub

import (
	"encoding/json"
	"fmt"
	"html/template"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/goccy/go-yaml"
	"github.com/xtls/xray-core/infra/conf/serial"

	"github.com/mhsanaei/3x-ui/v2/database"
	"github.com/mhsanaei/3x-ui/v2/database/model"
	"github.com/mhsanaei/3x-ui/v2/xray"
)

// testDB holds one subscription "s" with a VMess and a Trojan client.
func testDB(t *testing.T) {
	t.Helper()
	if err := database.InitDB(filepath.Join(t.TempDir(), "x-ui.db")); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { database.CloseDB() })
	for i, in := range []struct {
		protocol model.Protocol
		client   string
	}{
		{"vmess", `"email":"a","id":"` + testUUID + `","security":"auto"`},
		{"vless", `"email":"b","id":"` + testUUID + `"`},
	} {
		inbound := &model.Inbound{
			Tag: string(in.protocol), Enable: true, Port: 2000 + i, Protocol: in.protocol, Remark: string(in.protocol),
			Settings:       `{"clients":[{` + in.client + `,"subId":"s","enable":true}],"decryption":"none"}`,
			StreamSettings: `{"network":"tcp","tcpSettings":{}}`,
		}
		if err := database.GetDB().Create(inbound).Error; err != nil {
			t.Fatal(err)
		}
		stats := &xray.ClientTraffic{InboundId: inbound.Id, Email: []string{"a", "b"}[i], Enable: true, Up: 1 << 20, Total: 1 << 30}
		if err := database.GetDB().Create(stats).Error; err != nil {
			t.Fatal(err)
		}
	}
}

func testEngine(options SubOptions) *gin.Engine {
	gin.SetMode(gin.TestMode)
	engine := gin.New()
	engine.SetFuncMap(template.FuncMap{"i18n": func(key string, _ ...string) string { return key }})
	if err := setEmbeddedTemplates(engine); err != nil {
		panic(err)
	}
	NewSUBController(engine.Group("/"), "/sub/", "/json/", "/clash/", true, true, false, false, "-ieo", "10",
		"", "", "", "", "", "", "", "", false, "", options)
	return engine
}

// get requests path; headers are name, value pairs.
func get(engine *gin.Engine, path string, headers ...string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodGet, path, nil)
	for i := 0; i+1 < len(headers); i += 2 {
		req.Header.Set(headers[i], headers[i+1])
	}
	w := httptest.NewRecorder()
	engine.ServeHTTP(w, req)
	fetchNotes.Wait()
	return w
}

func TestHideSettingsHeader(t *testing.T) {
	testDB(t)
	for _, path := range []string{"/sub/s", "/json/s", "/clash/s"} {
		if got := get(testEngine(SubOptions{}), path); got.Code != 200 || got.Header().Get("Hide-Settings") != "" {
			t.Errorf("%s off: %d %q", path, got.Code, got.Header().Get("Hide-Settings"))
		}
		if got := get(testEngine(SubOptions{HideSettings: true}), path); got.Header().Get("Hide-Settings") != "1" {
			t.Errorf("%s on: header missing", path)
		}
	}
}

func TestLegacyClashRoute(t *testing.T) {
	testDB(t)
	if got := get(testEngine(SubOptions{}), "/clash-legacy/s"); got.Code != 404 {
		t.Fatalf("off by default, got %d", got.Code)
	}
	engine := testEngine(SubOptions{ClashLegacyPath: "/old/"})
	body := get(engine, "/old/s").Body.String()
	if !strings.Contains(body, "type: vmess") || strings.Contains(body, "type: vless") {
		t.Fatalf("legacy profile must keep VMess and drop VLESS:\n%s", body)
	}
	if body := get(engine, "/clash/s").Body.String(); !strings.Contains(body, "type: vless") {
		t.Fatalf("the normal profile must be unchanged:\n%s", body)
	}
	// overlapping paths must not panic the router
	for _, path := range []string{"/", "/sub/", "/sub/old/", "/assets/", "/a:b/"} {
		testEngine(SubOptions{ClashLegacyPath: path})
	}
}

func TestLegacyClashProxy(t *testing.T) {
	ss := legacyClashProxy(map[string]any{"type": "ss", "cipher": "chacha20-poly1305", "client-fingerprint": "chrome"})
	if ss["cipher"] != "chacha20-ietf-poly1305" || ss["client-fingerprint"] != nil {
		t.Errorf("ss: %v", ss)
	}
	for name, proxy := range map[string]map[string]any{
		"reality":     {"type": "trojan", "tls": true, "reality-opts": map[string]any{}},
		"xhttp":       {"type": "vmess", "cipher": "auto", "network": "xhttp"},
		"httpupgrade": {"type": "vmess", "cipher": "auto", "network": "ws", "ws-opts": map[string]any{"v2ray-http-upgrade": true}},
		"ss2022":      {"type": "ss", "cipher": "2022-blake3-aes-128-gcm"},
	} {
		if got := legacyClashProxy(proxy); got != nil {
			t.Errorf("%s must be dropped: %v", name, got)
		}
	}
}

func TestBrowserGetsPageOnEveryURL(t *testing.T) {
	testDB(t)
	engine := testEngine(SubOptions{ClashLegacyPath: "/old/"})
	for _, path := range []string{"/sub/s", "/json/s", "/clash/s", "/old/s"} {
		if got := get(engine, path, "Accept", "text/html,*/*"); !strings.Contains(got.Body.String(), "subscription-data") {
			t.Errorf("%s: browser did not get the page: %d", path, got.Code)
		}
		if got := get(engine, path+"?view=raw", "Accept", "text/html"); got.Code != 200 || strings.Contains(got.Body.String(), "subscription-data") {
			t.Errorf("%s: ?view=raw got %d", path, got.Code)
		}
		if got := get(engine, path, "Accept", "*/*"); got.Code != 200 || strings.Contains(got.Body.String(), "subscription-data") {
			t.Errorf("%s: client app got %d", path, got.Code)
		}
	}
}

func TestInvalidLink(t *testing.T) {
	testDB(t)
	engine := testEngine(SubOptions{ClashLegacyPath: "/old/"})
	for _, path := range []string{"/sub/none", "/json/none", "/clash/none", "/old/none"} {
		got := get(engine, path, "Accept", "text/html,*/*")
		if body := got.Body.String(); got.Code != 400 || !strings.HasPrefix(got.Header().Get("Content-Type"), "text/html") ||
			!strings.Contains(body, "pages.index.subLinkInvalid") || strings.Contains(body, "none") {
			t.Errorf("%s: browser got %d %s", path, got.Code, body)
		}
		if got := get(engine, path, "Accept", "*/*"); got.Code != 400 || got.Body.String() != "Error!" {
			t.Errorf("%s: client app got %d %s", path, got.Code, got.Body)
		}
	}
	if got := get(engine, "/sub/none?format=info", "Accept", "text/html"); got.Code != 400 || got.Body.String() != "Error!" {
		t.Errorf("info: %d %s", got.Code, got.Body)
	}
}

func TestUserAgentSelectsFormat(t *testing.T) {
	testDB(t)
	engine := testEngine(SubOptions{ClashUserAgent: userAgentPattern("(?i)mihomo"), JsonUserAgent: userAgentPattern("jsonapp")})
	plain := get(testEngine(SubOptions{}), "/sub/s", "User-Agent", "mihomo/1").Body.String()
	for agent, want := range map[string]string{"mihomo/1": "proxies:", "jsonapp": `"outbounds"`, "v2rayNG": plain} {
		if body := get(engine, "/sub/s", "User-Agent", agent).Body.String(); !strings.Contains(body, want) {
			t.Errorf("%s: %.80s", agent, body)
		}
	}
	if !strings.HasPrefix(plain, "vmess://") || userAgentPattern("(") != nil {
		t.Errorf("default output or bad pattern: %.40s", plain)
	}
}

func TestInfoAndOnline(t *testing.T) {
	testDB(t)
	previous := onlineClients
	t.Cleanup(func() { onlineClients = previous })
	engine := testEngine(SubOptions{})

	for _, online := range []bool{false, true} {
		onlineClients = func() []string {
			if online {
				return []string{"b"}
			}
			return []string{"someone-else"}
		}
		var info map[string]any
		body := get(engine, "/sub/s?format=info").Body.Bytes()
		if err := json.Unmarshal(body, &info); err != nil {
			t.Fatalf("%v: %s", err, body)
		}
		if info["isOnline"] != online || info["enabled"] != true || info["used"] == nil {
			t.Errorf("online=%v: %s", online, body)
		}
		if info["result"] != nil || strings.Contains(string(body), testUUID) {
			t.Errorf("info must not carry the links: %s", body)
		}
		page := get(engine, "/sub/s?html=1").Body.String()
		if !strings.Contains(page, fmt.Sprintf(`data-isonline="%v"`, online)) {
			t.Errorf("page does not say online=%v", online)
		}
	}
	if got := get(engine, "/sub/nobody?format=info"); got.Code != 400 {
		t.Errorf("unknown subscription: %d", got.Code)
	}
}

func TestInfoNode(t *testing.T) {
	testDB(t)
	off, on := testEngine(SubOptions{}), testEngine(SubOptions{InfoNode: true})
	lines := strings.Split(strings.TrimSpace(get(on, "/sub/s").Body.String()), "\n")
	// 2 GiB quota, 2 MiB used, no expiry
	if len(lines) != 3 || !strings.HasPrefix(lines[0], "socks://127.0.0.1:1080#2.00GB") {
		t.Fatalf("links: %v", lines)
	}
	if strings.Contains(get(off, "/sub/s").Body.String(), "socks://") || strings.Contains(get(on, "/sub/s?html=1").Body.String(), "socks://") {
		t.Error("the info entry belongs to the on state and to client apps only")
	}

	var configs []json.RawMessage
	if err := json.Unmarshal(get(on, "/json/s").Body.Bytes(), &configs); err != nil || len(configs) != 3 {
		t.Fatalf("json: %d %v", len(configs), err)
	}
	decoded, err := serial.DecodeJSONConfig(strings.NewReader(string(configs[0])))
	if err == nil {
		_, err = decoded.Build()
	}
	if err != nil {
		t.Errorf("info config does not load in the core: %v", err)
	}

	var profile struct {
		Proxies []map[string]any
		Groups  []struct{ Proxies []string } `yaml:"proxy-groups"`
	}
	if err := yaml.Unmarshal(get(on, "/clash/s").Body.Bytes(), &profile); err != nil {
		t.Fatal(err)
	}
	if profile.Proxies[0]["type"] != "socks5" || profile.Groups[0].Proxies[0] == profile.Proxies[0]["name"] {
		t.Errorf("info entry must lead the list but not be selected: %v %v", profile.Proxies[0], profile.Groups[0].Proxies)
	}
}

func TestTimeLeft(t *testing.T) {
	for expiry, want := range map[int64]string{
		0: "", 90_000_000: "1D,1H⏳", 3_600_000: "1H⏳", 60_000: "1M⏳", -172_800_000: "2D⏳",
	} {
		now := int64(0)
		if got := timeLeft(expiry, now); got != want {
			t.Errorf("%d: %q, want %q", expiry, got, want)
		}
	}
}

func TestInfoRemarkBeforeFirstUse(t *testing.T) {
	testDB(t)
	if err := database.GetDB().Model(&xray.ClientTraffic{}).Where("1 = 1").Update("expiry_time", -3*3600*1000).Error; err != nil {
		t.Fatal(err)
	}
	s := NewSubService(true, "-ieo")
	s.infoNode = true
	if got := s.infoRemark("s"); !strings.HasSuffix(got, "-3H⏳") {
		t.Errorf("got %q", got)
	}
}

func TestIncy(t *testing.T) {
	testDB(t)
	engine := testEngine(SubOptions{IncyRouting: "incy://routing/onadd/x", IncyHeaders: "sort-order: ping\r\nBanner-Text: سلام\nX-Evil: 1\n"})
	incy := get(engine, "/sub/s", "User-Agent", "INCY/1.0/ios")
	if !strings.HasSuffix(incy.Body.String(), "incy://routing/onadd/x\n") {
		t.Errorf("routing line: %s", incy.Body)
	}
	h := incy.Header()
	if h.Get("Sort-Order") != "ping" || !strings.HasPrefix(h.Get("Banner-Text"), "base64:") || h.Get("X-Evil") != "" || h.Get("Routing-Enable") != "" {
		t.Errorf("headers: %v", h)
	}
	other := get(engine, "/sub/s", "User-Agent", "Happ/1.0")
	if strings.Contains(other.Body.String(), "incy://") || other.Header().Get("Sort-Order") != "" || other.Header().Get("Routing-Enable") != "false" {
		t.Errorf("other apps must see no change: %v", other.Header())
	}
}

// The stored settings must reach the server, not only SubOptions built by hand.
func TestSettingsReachTheServer(t *testing.T) {
	testDB(t)
	theme := t.TempDir()
	if err := os.WriteFile(filepath.Join(theme, "sub.html"), []byte("mine"), 0o600); err != nil {
		t.Fatal(err)
	}
	for key, value := range map[string]string{
		"subHideSettings": "true", "subInfoNode": "true", "subClashLegacyPath": "/old/", "subThemeDir": theme,
		"subClashUserAgentRegex": "mihomo", "subJsonUserAgentRegex": "jsonapp",
		"subIncyEnableRouting": "true", "subIncyRoutingRules": "incy://routing/onadd/x", "subIncyHeaders": "Sort-Order: ping",
		"subEncrypt": "false", "subShowInfo": "false", "subJsonEnable": "true",
	} {
		if err := database.GetDB().Create(&model.Setting{Key: key, Value: value}).Error; err != nil {
			t.Fatal(err)
		}
	}
	engine, err := NewServer().initRouter()
	if err != nil {
		t.Fatal(err)
	}
	incy := get(engine, "/sub/s", "User-Agent", "INCY/1.0")
	if incy.Header().Get("Hide-Settings") != "1" || incy.Header().Get("Sort-Order") != "ping" ||
		!strings.Contains(incy.Body.String(), "socks://") || !strings.Contains(incy.Body.String(), "incy://") {
		t.Errorf("incy: %v %s", incy.Header(), incy.Body)
	}
	if got := get(engine, "/old/s"); got.Code != 200 {
		t.Errorf("legacy path: %d", got.Code)
	}
	for agent, want := range map[string]string{"mihomo": "proxies:", "jsonapp": `"outbounds"`} {
		if body := get(engine, "/sub/s", "User-Agent", agent).Body.String(); !strings.Contains(body, want) {
			t.Errorf("%s: %.80s", agent, body)
		}
	}
	for path, code := range map[string]int{"/assets/": 404, "/assets/js/": 404, "/assets/js/subscription.js": 200} {
		if got := get(engine, path); got.Code != code {
			t.Errorf("%s: %d, want %d", path, got.Code, code)
		}
	}
	if got := get(engine, "/sub/s?html=1").Body.String(); got != "mine" {
		t.Errorf("theme: %.80s", got)
	}
}
