package sub

import (
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mhsanaei/3x-ui/v2/database"
	"github.com/mhsanaei/3x-ui/v2/database/model"
	"github.com/mhsanaei/3x-ui/v2/logger"
	"github.com/op/go-logging"
	"github.com/xtls/xray-core/infra/conf/serial"
	_ "github.com/xtls/xray-core/main/distro/all"
)

const testUUID = "b831381d-6324-4d53-ad4f-8cda48b30811"

// Every subscription config must load in the pinned core, with all JSON options on.
func TestSubscriptionLoadsInCore(t *testing.T) {
	logger.InitLogger(logging.ERROR)
	if err := database.InitDB(filepath.Join(t.TempDir(), "x-ui.db")); err != nil {
		t.Fatal(err)
	}
	defer database.CloseDB()

	const tls = `"security":"tls","tlsSettings":{"serverName":"a.example.com","settings":{"fingerprint":"chrome"}}`
	const masks = `"finalmask":{"udp":[{"type":"header-wechat","settings":{}},{"type":"mkcp-aes128gcm","settings":{"password":"p"}}]}`
	client := func(extra string) string {
		return `{"email":"EMAIL","subId":"s","enable":true,` + extra + `}`
	}
	cases := []struct {
		name, protocol, settings, stream string
	}{
		{"vmess", "vmess", `{"clients":[` + client(`"id":"`+testUUID+`","security":"auto"`) + `]}`, `{"network":"ws","wsSettings":{"path":"/"},` + tls + `}`},
		{"vision", "vless", `{"clients":[` + client(`"id":"`+testUUID+`","flow":"xtls-rprx-vision"`) + `],"decryption":"none"}`, `{"network":"tcp","tcpSettings":{},` + tls + `}`},
		{"reality", "vless", `{"clients":[` + client(`"id":"`+testUUID+`"`) + `],"decryption":"none"}`, `{"network":"tcp","tcpSettings":{},"security":"reality","realitySettings":{"serverNames":["a.example.com"],"shortIds":["ab"],"settings":{"publicKey":"9tvlUUoXmM9ohe92pTQr6Kai7IhJUdFRbk_J_h99rEs","fingerprint":"chrome"}}}`},
		{"kcp", "vless", `{"clients":[` + client(`"id":"`+testUUID+`"`) + `],"decryption":"none"}`, `{"network":"kcp","kcpSettings":{},` + masks + `,` + tls + `}`},
		{"trojan", "trojan", `{"clients":[` + client(`"password":"p"`) + `]}`, `{"network":"tcp","tcpSettings":{},` + tls + `}`},
		{"ss2022", "shadowsocks", `{"method":"2022-blake3-aes-128-gcm","password":"MTIzNDU2Nzg5MDEyMzQ1Ng==","clients":[` + client(`"password":"MTIzNDU2Nzg5MDEyMzQ1Ng=="`) + `]}`, `{"network":"tcp","tcpSettings":{}}`},
		{"ss", "shadowsocks", `{"method":"chacha20-ietf-poly1305","password":"","clients":[` + client(`"password":"p"`) + `]}`, `{"network":"tcp","tcpSettings":{}}`},
		{"hysteria", "hysteria", `{"version":2,"clients":[` + client(`"auth":"p"`) + `]}`, `{"network":"hysteria","hysteriaSettings":{"version":2},` + tls + `}`},
		{"ssreality", "shadowsocks", `{"method":"chacha20-ietf-poly1305","password":"","network":"tcp","clients":[` + client(`"password":"p"`) + `]}`, `{"network":"tcp","tcpSettings":{},"security":"reality","realitySettings":{"serverNames":["a.example.com"],"shortIds":["ab"],"settings":{"publicKey":"9tvlUUoXmM9ohe92pTQr6Kai7IhJUdFRbk_J_h99rEs","fingerprint":"chrome"}}}`},
		{"xdrive", "vless", `{"clients":[` + client(`"id":"`+testUUID+`"`) + `],"decryption":"mlkem768x25519plus.native.600s.kKJ-NXFlBkbRCQ-P1ZJPCHSsL2D2d2g_q0Hf1ecdRU0","encryption":"mlkem768x25519plus.native.0rtt.NTp8vzcRmrOLRiDCYnecdV8Q3qFv-uUnPOZti6gAcWo"}`, `{"network":"xdrive","security":"none","xdriveSettings":{"service":"local","remoteFolder":"/tmp/xd"}}`},
	}
	for i, c := range cases {
		err := database.GetDB().Create(&model.Inbound{
			Tag: c.name, Enable: true, Port: 2000 + i, Protocol: model.Protocol(c.protocol), Remark: c.name,
			Settings: strings.ReplaceAll(c.settings, "EMAIL", c.name), StreamSettings: c.stream,
		}).Error
		if err != nil {
			t.Fatal(err)
		}
	}

	service := NewSubJsonService(
		`{"packets":"tlshello","length":"100-200","interval":"10-20","maxSplit":"300-400"}`,
		`[{"type":"rand","packet":"10-20","delay":"10-16","applyTo":"ip"}]`,
		`{"enabled":true,"concurrency":8,"xudpConcurrency":16,"xudpProxyUDP443":"reject"}`,
		`[{"type":"field","outboundTag":"direct","domain":["a.example.org"]}]`,
		NewSubService(false, "-ieo"))
	body, _, err := service.GetJson("s", "server.example.com")
	if err != nil {
		t.Fatal(err)
	}
	var configs []json.RawMessage
	if err := json.Unmarshal([]byte(body), &configs); err != nil || len(configs) != len(cases) {
		t.Fatalf("got %d configs for %d inbounds: %v", len(configs), len(cases), err)
	}
	for _, raw := range configs {
		var head struct {
			Remarks   string
			Outbounds []struct {
				Settings map[string]any
				Mux      map[string]any
			}
		}
		json.Unmarshal(raw, &head)
		proxy := head.Outbounds[0]
		if _, nested := proxy.Settings["vnext"]; nested || proxy.Settings["servers"] != nil {
			t.Errorf("%s: nested settings", head.Remarks)
		}
		if proxy.Mux == nil {
			t.Errorf("%s: mux for older clients is gone", head.Remarks)
		}
		if flow, _ := proxy.Settings["flow"].(string); flow != "" {
			multiplex, _ := proxy.Settings["multiplex"].(map[string]any)
			if proxy.Mux["concurrency"] != float64(-1) || multiplex["maxInnerConns"] != nil {
				t.Errorf("%s: TCP mux left on with Vision: %v %v", head.Remarks, proxy.Mux, multiplex)
			}
		}
		decoded, err := serial.DecodeJSONConfig(strings.NewReader(string(raw)))
		if err == nil {
			_, err = decoded.Build()
		}
		if err != nil {
			t.Errorf("%s: %v", head.Remarks, err)
		}
	}

	link := NewSubService(false, "-ieo")
	links, _, _, err := link.GetSubs("s", "server.example.com")
	if err != nil {
		t.Fatal(err)
	}
	all := strings.Join(links, "\n")
	if !strings.Contains(all, "mkcp-legacy") || strings.Contains(all, "mkcp-aes128gcm") || !strings.Contains(all, "headerType=wechat-video") {
		t.Errorf("kcp link: %s", all)
	}
}
