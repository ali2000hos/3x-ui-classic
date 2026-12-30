package sub

import (
	"encoding/base64"
	"fmt"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mhsanaei/3x-ui/v2/database"
	"github.com/mhsanaei/3x-ui/v2/database/model"
	"github.com/mhsanaei/3x-ui/v2/util/destination"
	"github.com/mhsanaei/3x-ui/v2/xray"
)

var (
	germany, france, gone = destination.ID("de"), destination.ID("fr"), destination.ID("gone")
	destinationFormats    = []string{"links", "json", "clash", "sing-box"}
)

// destinationDB has one inbound per protocol, each with a client "a" (ticks as given)
// and a client "b" of another subscription without ticks.
func destinationDB(t *testing.T, ticks string, protocols ...model.Protocol) {
	t.Helper()
	if err := database.InitDB(filepath.Join(t.TempDir(), "x-ui.db")); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { database.CloseDB() })
	template := fmt.Sprintf(`{"outbounds":[{"tag":"de","protocol":"freedom"},{"tag":"fr","protocol":"freedom"}],"exits":[{"id":%q,"tag":"de","name":"Germany"},{"id":%q,"tag":"fr","name":"France"}]}`, germany, france)
	if err := database.GetDB().Create(&model.Setting{Key: "xrayTemplateConfig", Value: template}).Error; err != nil {
		t.Fatal(err)
	}
	for i, protocol := range protocols {
		stream := `{"network":"tcp","tcpSettings":{}}`
		settings := `"decryption":"none"`
		if protocol == "hysteria" {
			stream = `{"network":"hysteria","security":"tls","tlsSettings":{"serverName":"example.com"},"hysteriaSettings":{"version":2}}`
			settings = `"version":2`
		}
		if protocol == model.Trojan {
			stream = `{"network":"tcp","security":"tls","tlsSettings":{"serverName":"example.com"}}`
		}
		credentials := func(n string) string {
			return fmt.Sprintf(`"id":"%s","password":"pw-%s","auth":"auth-%s"`, testUUID, n, n)
		}
		inbound := &model.Inbound{
			Tag: string(protocol), Enable: true, Port: 2000 + i, Protocol: protocol, Remark: string(protocol),
			Settings: `{"clients":[{"email":"a","subId":"s","enable":true,` + credentials("a") + ticks + `},` +
				`{"email":"b","subId":"other","enable":true,` + credentials("b") + `}],` + settings + `}`,
			StreamSettings: stream,
		}
		if err := database.GetDB().Create(inbound).Error; err != nil {
			t.Fatal(err)
		}
		if i == 0 {
			row := &xray.ClientTraffic{InboundId: inbound.Id, Email: "a", Enable: true, Up: 100, Down: 200}
			if err := database.GetDB().Create(row).Error; err != nil {
				t.Fatal(err)
			}
		}
	}
}

// export returns a subscription in one format, with vmess links decoded, and its traffic.
func export(t *testing.T, format, subID string, service *SubService) (body, traffic string) {
	t.Helper()
	var err error
	switch format {
	case "links":
		links, _, total, e := service.GetSubs(subID, "example.com")
		err, traffic = e, fmt.Sprintf("upload=%d; download=%d", total.Up, total.Down)
		for _, link := range strings.Fields(strings.ReplaceAll(strings.Join(links, "\n"), " ", "%20")) {
			if raw, ok := strings.CutPrefix(link, "vmess://"); ok {
				decoded, _ := base64.StdEncoding.DecodeString(raw)
				link = string(decoded)
			}
			body += link + "\n"
		}
		body = strings.NewReplacer("%20", " ", "%C2%B7", "·").Replace(body)
	case "json":
		body, traffic, err = NewSubJsonService("", "", "", "", service).GetJson(subID, "example.com")
	case "clash":
		body, traffic, err = NewSubClashService(service).GetClash(subID, "example.com")
	case "sing-box":
		body, traffic, err = NewSubClashService(service).GetSingBox(subID, "example.com", nil)
	}
	if err != nil {
		t.Fatal(format, err)
	}
	return body, traffic
}

func TestDestinations(t *testing.T) {
	ticks := fmt.Sprintf(`,"exits":[%q,%q,%q]`, germany, france, gone)
	for protocol, own := range map[model.Protocol]string{model.VLESS: testUUID, model.VMESS: testUUID, model.Trojan: "pw-a", "hysteria": "auth-a"} {
		t.Run(string(protocol), func(t *testing.T) {
			destinationDB(t, ticks, protocol)
			service := NewSubService(false, "-ieo")
			for _, format := range destinationFormats {
				other, _ := export(t, format, "other", service)
				if theirs := map[model.Protocol]string{model.VLESS: testUUID, model.VMESS: testUUID, model.Trojan: "pw-b", "hysteria": "auth-b"}[protocol]; !strings.Contains(other, theirs) {
					t.Fatalf("%s: the client without ticks has no entry:\n%s", format, other)
				}
				for range 2 { // the second request reads the cache
					body, traffic := export(t, format, "s", service)
					for id, name := range map[string]string{germany: "Germany", france: "France"} {
						secret := destination.Secret(string(protocol), own, id)
						if !strings.Contains(body, secret) || !strings.Contains(body, name+" · "+string(protocol)+"-a") {
							t.Fatalf("%s: no entry for %s (%s):\n%s", format, name, secret, body)
						}
					}
					if strings.Contains(body, own) || strings.Contains(body, destination.Secret(string(protocol), own, gone)) || strings.Contains(body, "/~"+germany) {
						t.Fatalf("%s: exports more than the ticked exits:\n%s", format, body)
					}
					if strings.Contains(body, exitSetting) {
						t.Fatalf("%s: the marker leaks:\n%s", format, body)
					}
					if !strings.Contains(traffic, "upload=100; download=200") {
						t.Fatalf("%s: traffic = %q", format, traffic)
					}
				}
				if again, _ := export(t, format, "other", service); again != other || strings.Contains(again, "Germany") {
					t.Fatalf("%s: the client without ticks changed:\n%s", format, again)
				}
			}
		})
	}
}

func TestDestinationsNoneLeft(t *testing.T) {
	destinationDB(t, fmt.Sprintf(`,"exits":[%q]`, gone), model.VLESS)
	service := NewSubService(false, "-ieo")
	for _, format := range destinationFormats[:3] {
		if body, _ := export(t, format, "s", service); body != "" {
			t.Fatalf("%s: a gone exit still has an entry:\n%s", format, body)
		}
	}
	if body, _, err := NewSubClashService(service).GetSingBox("s", "example.com", nil); err == nil {
		t.Fatal("sing-box: a gone exit still has an entry:", body)
	}
}

func TestDestinationsRemarkTemplate(t *testing.T) {
	destinationDB(t, fmt.Sprintf(`,"exits":[%q]`, germany), model.VLESS)
	service := NewSubService(false, "-ieo")
	service.remarkTemplate = "{{EMAIL}} on {{INBOUND}}"
	if body, _ := export(t, "links", "s", service); !strings.Contains(body, "#Germany · a on vless") {
		t.Fatal(body)
	}
}

// Ticks that do nothing leave every format as it was without them.
func TestDestinationsWithoutTicks(t *testing.T) {
	outputs := func(ticks string) (all string) {
		destinationDB(t, ticks, model.VLESS, model.VMESS, model.Trojan, "hysteria")
		for _, format := range destinationFormats {
			body, traffic := export(t, format, "s", NewSubService(false, "-ieo"))
			all += body + traffic
		}
		database.CloseDB()
		return all
	}
	if before, after := outputs(""), outputs(`,"exits":[]`); before != after || strings.Contains(before, "·") {
		t.Fatalf("output changed:\n%s\n---\n%s", before, after)
	}
}

// A JSON group takes every destination entry, and a chain still has one first hop.
func TestDestinationsGroupsAndChain(t *testing.T) {
	destinationDB(t, fmt.Sprintf(`,"exits":[%q,%q]`, germany, france), model.VLESS, model.Trojan)
	service := NewSubService(false, "-ieo")
	jsonService := NewSubJsonService("", "", "", "", service)
	jsonService.balancer = &jsonBalancer{Strategy: "leastPing", Remarks: "Auto"}
	body, _, err := jsonService.GetJson("s", "example.com")
	if err != nil || !strings.Contains(body, `"proxy-4"`) || strings.Contains(body, `"proxy-5"`) {
		t.Fatal(err, body)
	}
	chain := &subProfile{Name: "c", Chain: "vless"}
	if body, _, err = NewSubJsonService("", "", "", "", service).GetProfileJSON("s", "example.com", chain); err != nil || !strings.Contains(body, "first-hop") {
		t.Fatal(err, body)
	}
	if body, _, err = NewSubClashService(service).GetMihomo("s", "example.com", chain); err != nil || !strings.Contains(body, "dialer-proxy") {
		t.Fatal(err, body)
	}
}

func TestDestinationsIgnoredAndUnreadable(t *testing.T) {
	client := model.Client{Email: "a", Exits: []string{germany}}
	var exits exitNames
	for _, protocol := range []model.Protocol{model.Shadowsocks, model.SingBox} {
		// Shadowsocks has destinations with the 2022 methods only
		in := &model.Inbound{Protocol: protocol, Settings: fmt.Sprintf(`{"method":"aes-256-gcm","clients":[{"email":"a","password":"p","exits":[%q]}]}`, germany)}
		if got := destinations(in, client, &exits); len(got) != 1 || got[0].inbound != in {
			t.Fatal(protocol, "must ignore ticks", got)
		}
	}
	destinationDB(t, fmt.Sprintf(`,"exits":[%q]`, germany), model.VLESS)
	if err := database.GetDB().Model(&model.Setting{}).Where("key = ?", "xrayTemplateConfig").Update("value", "{").Error; err != nil {
		t.Fatal(err)
	}
	if body, _ := export(t, "links", "s", NewSubService(false, "-ieo")); body != "" {
		t.Fatal("unreadable exits must leave the entries out:", body)
	}
}
