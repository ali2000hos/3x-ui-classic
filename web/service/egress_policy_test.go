package service

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mhsanaei/3x-ui/v2/database"
	"github.com/mhsanaei/3x-ui/v2/database/model"
	"github.com/mhsanaei/3x-ui/v2/logger"
	"github.com/mhsanaei/3x-ui/v2/xray"

	"github.com/op/go-logging"
	"golang.org/x/net/dns/dnsmessage"
)

func TestPrivateEgressPolicy(t *testing.T) {
	t.Setenv("XUI_BLOCK_PRIVATE_EGRESS", "false")
	if externalTransport(nil) != http.DefaultTransport {
		t.Fatal("default changed")
	}
	t.Setenv("XUI_BLOCK_PRIVATE_EGRESS", "true")
	for _, address := range []string{"127.0.0.1", "10.0.1.2", "[::1]", "[::ffff:192.168.10.1]", "169.254.169.254", "100.64.0.1", "[fd12::3]"} {
		request, err := http.NewRequest("GET", "https://"+address+"/", nil)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = externalTransport(nil).RoundTrip(request); !errors.Is(err, ErrCustomGeoSSRFBlocked) {
			t.Errorf("address %s: %v", address, err)
		}
	}
	if ip, err := publicDestination(context.Background(), "1.1.1.1"); ip != "1.1.1.1" || err != nil {
		t.Fatal(ip, err)
	}
}

// The template of an install that began before the dial-time rule stays as it was.
func TestTemplateBlocksPrivateDialOnNewInstalls(t *testing.T) {
	if err := database.InitDB(filepath.Join(t.TempDir(), "x-ui.db")); err != nil {
		t.Fatal(err)
	}
	defer database.CloseDB()
	fresh, err := new(SettingService).GetXrayConfigTemplate()
	if err != nil || fresh != xrayTemplateConfig || !strings.Contains(fresh, privateDialRule) {
		t.Fatal(err, fresh)
	}
	if err := database.GetDB().Where("seeder_name = ?", "BlockPrivateDial").Delete(&model.HistoryOfSeeders{}).Error; err != nil {
		t.Fatal(err)
	}
	old, err := new(SettingService).GetXrayConfigTemplate()
	if err != nil || strings.Contains(old, "firewall") || !json.Valid([]byte(old)) {
		t.Fatal(err, old)
	}
}

// Drives the official core with the built-in template: a proxy user cannot reach the server's
// own services by name, while the panel's API and the core's private DNS work.
func TestDefaultTemplateLive(t *testing.T) {
	binary := os.Getenv("POLICY_XRAY_BINARY")
	if binary == "" {
		t.Skip("set POLICY_XRAY_BINARY to a verified executable beside geoip.dat and geosite.dat")
	}
	logger.InitLogger(logging.CRITICAL)
	dir := t.TempDir()
	t.Setenv("XUI_BIN_FOLDER", dir)
	t.Setenv("XUI_LOG_FOLDER", dir)
	t.Setenv("XUI_DB_FOLDER", dir)
	for from, to := range map[string]string{binary: xray.GetBinaryName(), filepath.Join(filepath.Dir(binary), "geoip.dat"): "geoip.dat",
		filepath.Join(filepath.Dir(binary), "geosite.dat"): "geosite.dat"} {
		if err := os.Symlink(from, filepath.Join(dir, to)); err != nil {
			t.Fatal(err)
		}
	}
	if err := database.InitDB(filepath.Join(dir, "x-ui.db")); err != nil {
		t.Fatal(err)
	}
	defer database.CloseDB()

	// a private DNS server that answers 127.0.0.1 to everything
	packets, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var queries atomic.Int32
	defer packets.Close()
	go func() {
		buffer := make([]byte, 1500)
		for {
			n, peer, err := packets.ReadFrom(buffer)
			if err != nil {
				return
			}
			queries.Add(1)
			var message dnsmessage.Message
			if message.Unpack(buffer[:n]) != nil || len(message.Questions) == 0 {
				continue
			}
			question := message.Questions[0]
			reply := dnsmessage.Message{Header: dnsmessage.Header{ID: message.ID, Response: true}, Questions: message.Questions[:1]}
			if question.Type == dnsmessage.TypeA {
				reply.Answers = []dnsmessage.Resource{{
					Header: dnsmessage.ResourceHeader{Name: question.Name, Type: question.Type, Class: question.Class, TTL: 60},
					Body:   &dnsmessage.AResource{A: [4]byte{127, 0, 0, 1}},
				}}
			}
			if packed, err := reply.Pack(); err == nil {
				packets.WriteTo(packed, peer)
			}
		}
	}()

	site := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { io.WriteString(w, "secret") }))
	defer site.Close()
	port, err := findAvailablePort()
	if err != nil {
		t.Fatal(err)
	}
	template := func(change func(config, direct map[string]any)) {
		var config map[string]any
		if err := json.Unmarshal([]byte(xrayTemplateConfig), &config); err != nil {
			t.Fatal(err)
		}
		config["inbounds"] = append(config["inbounds"].([]any), map[string]any{"tag": "in", "listen": "127.0.0.1", "port": port, "protocol": "http"})
		config["dns"] = map[string]any{"servers": []any{map[string]any{"address": "127.0.0.1", "port": packets.LocalAddr().(*net.UDPAddr).Port}}}
		direct := config["outbounds"].([]any)[0].(map[string]any)
		direct["settings"].(map[string]any)["domainStrategy"] = "UseIP"
		change(config, direct["settings"].(map[string]any))
		raw, _ := json.Marshal(config)
		if err := new(SettingService).saveSetting("xrayTemplateConfig", string(raw)); err != nil {
			t.Fatal(err)
		}
	}
	proxy, _ := url.Parse(fmt.Sprintf("http://127.0.0.1:%d", port))
	client := &http.Client{Timeout: 3 * time.Second, Transport: &http.Transport{Proxy: http.ProxyURL(proxy), DisableKeepAlives: true}}
	reaches := func(host string) bool {
		_, sitePort, _ := net.SplitHostPort(site.Listener.Addr().String())
		response, err := client.Get("http://" + net.JoinHostPort(host, sitePort))
		if err != nil {
			return false
		}
		defer response.Body.Close()
		body, _ := io.ReadAll(response.Body)
		return string(body) == "secret"
	}

	var service XrayService
	template(func(_, _ map[string]any) {})
	if err := service.RestartXray(true); err != nil {
		t.Fatal(err)
	}
	defer service.StopXray()
	if err := waitForPort(t.Context(), port, 5*time.Second); err != nil {
		t.Fatal(err)
	}
	for _, host := range []string{"127.0.0.1", "service.example"} {
		if reaches(host) {
			t.Error("a proxy user reached a private service through", host)
		}
	}
	if queries.Load() == 0 {
		t.Error("the core did not reach its private DNS server")
	}
	if _, _, err := service.GetXrayTraffic(); err != nil {
		t.Error("traffic:", err)
	}
	if conn, err := net.Dial("tcp", loopback(p.GetAPIPort())); err == nil {
		conn.Close()
		t.Error("the API still listens on TCP")
	}

	template(func(config, _ map[string]any) {
		config["outbounds"] = append(config["outbounds"].([]any), map[string]any{"tag": "added", "protocol": "freedom"})
	})
	if err := service.ApplyLive(); err != nil {
		t.Error("live change over the socket:", err)
	}

	template(func(_, settings map[string]any) { delete(settings, "firewall") })
	if err := service.RestartXray(false); err != nil {
		t.Fatal("restart:", err)
	}
	if err := waitForPort(t.Context(), port, 5*time.Second); err != nil {
		t.Fatal(err)
	}
	if !reaches("service.example") {
		t.Error("the check above proves nothing: without the rule the name does not lead to the service")
	}
	if _, _, err := service.GetXrayTraffic(); err != nil {
		t.Error("traffic after a restart:", err)
	}
}
