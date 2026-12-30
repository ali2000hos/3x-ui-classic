package sub

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"io"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/mhsanaei/3x-ui/v2/database"
	"github.com/mhsanaei/3x-ui/v2/web/service"
	"github.com/mhsanaei/3x-ui/v2/xray"
)

func TestSubscriptionExportRegression(t *testing.T) {
	testDB(t)
	e := testEngine(SubOptions{})
	for _, path := range []string{"/sub/s", "/json/s", "/clash/s"} {
		w := get(e, path)
		if w.Code != 200 || w.Header().Get("Cache-Control") != "no-store" || !strings.Contains(w.Header().Get("Subscription-Userinfo"), "upload=2097152") {
			t.Fatal(path, w.Code, w.Header())
		}
		if path == "/sub/s" && !strings.Contains(w.Body.String(), "vmess://") {
			t.Fatal("missing legacy links")
		}
		if path == "/json/s" && !json.Valid(w.Body.Bytes()) {
			t.Fatal("invalid json")
		}
		if path == "/clash/s" && !strings.Contains(w.Body.String(), "proxies:") {
			t.Fatal("missing proxies")
		}
	}
}

func TestExportIsolation(t *testing.T) {
	testDB(t)
	e := testEngine(SubOptions{JsonProfiles: `[{"name":"only","inbounds":["vless"]}]`})
	for _, path := range []string{"/sub/unknown?export=zip", "/sub/s?export=zip&profile=missing", "/sub/s?export=sing-box&version=1.8.0"} {
		if w := get(e, path); w.Code < 400 || strings.Contains(w.Body.String(), testUUID) {
			t.Fatal(path, w.Code)
		}
	}
	w := get(e, "/sub/s?export=zip&profile=only")
	z, err := zip.NewReader(bytes.NewReader(w.Body.Bytes()), int64(w.Body.Len()))
	if err != nil || len(z.File) < 4 {
		t.Fatal(w.Code, err)
	}
	for _, f := range z.File {
		r, err := f.Open()
		if err != nil {
			t.Fatal(err)
		}
		b, err := io.ReadAll(r)
		r.Close()
		if err != nil || strings.Contains(f.Name, "/") || bytes.Contains(b, []byte("vmess://")) || bytes.Contains(b, []byte(":2000")) {
			t.Fatal(f.Name, err)
		}
		if strings.HasSuffix(f.Name, ".json") && !json.Valid(b) {
			t.Fatal(f.Name)
		}
	}
	if err := (&service.ClientExtrasService{}).SetDeviceLimit("b", 1); err != nil {
		t.Fatal(err)
	}
	if w := get(e, "/sub/s?export=zip"); w.Code != 403 {
		t.Fatal("device restriction bypass", w.Code)
	}
	if err := database.GetDB().Model(&xray.ClientTraffic{}).Where("email=?", "b").Update("up", int64(1<<30)).Error; err != nil {
		t.Fatal(err)
	}
	if w := get(e, "/sub/s?export=zip&profile=only", "X-HWID", "device-1"); w.Code < 400 {
		t.Fatal("quota bypass")
	}
}

func TestExportAccessAndCompatibility(t *testing.T) {
	testDB(t)
	e := testEngine(SubOptions{})
	for _, tc := range []struct {
		q, ua string
		code  int
	}{
		{"sing-box", "sing-box/1.12.0", 422}, {"sing-box", "sing-box/1.14.12", 200}, {"xray&version=26.12.22", "", 200}, {"mihomo&version=1.19.36", "", 200}, {"mihomo&version=0.1.0", "", 422}, {"links", "", 200}, {"wireguard", "", 422}, {"bad", "", 400},
	} {
		w := get(e, "/sub/s?export="+tc.q, "User-Agent", tc.ua)
		if w.Code != tc.code || w.Header().Get("Cache-Control") != "no-store" {
			t.Fatal(tc, w.Code)
		}
	}
	for _, name := range []string{"../leak.conf", "dir/file", "a\\b", "invalid:stream", ""} {
		if _, err := zipConfigs(map[string][]byte{name: []byte("test")}); err == nil {
			t.Fatal(name)
		}
	}
	if _, err := zipConfigs(map[string][]byte{"large": make([]byte, 16<<20+1)}); err == nil {
		t.Fatal("oversized archive")
	}
}

func TestExportDisabledFormats(t *testing.T) {
	testDB(t)
	engine := testEngine(SubOptions{})
	// Registered formats cannot be switched off after the router has been mounted.
	c := &SUBController{}
	for _, format := range []string{"xray", "mihomo", "sing-box"} {
		engine.GET("/blocked/"+format, func(ctx *gin.Context) { c.export(ctx, format) })
		if w := get(engine, "/blocked/"+format); w.Code != 404 {
			t.Fatal(format, w.Code)
		}
	}
}

// The old client form saved tgId as "". Such a client is served like any other.
func TestExportTextTgID(t *testing.T) {
	testDB(t)
	if err := database.GetDB().Exec(`UPDATE inbounds SET settings = replace(settings, '"enable":true', '"enable":true,"tgId":""')`).Error; err != nil {
		t.Fatal(err)
	}
	e := testEngine(SubOptions{})
	for _, format := range []string{"links", "sing-box", "zip"} {
		if w := get(e, "/sub/s?export="+format); w.Code != 200 {
			t.Error(format, w.Code)
		}
	}
	if err := database.GetDB().Exec(`UPDATE inbounds SET settings = replace(settings, '"enable":true', '"enable":false')`).Error; err != nil {
		t.Fatal(err)
	}
	if w := get(e, "/sub/s?export=links"); w.Code != 404 {
		t.Error("disabled client", w.Code)
	}
}
