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
)

// jsonConfigs renders the JSON subscription of two VLESS inbounds with options
// and loads every config in the pinned core.
func jsonConfigs(t *testing.T, stream string, options SubOptions, rules ...string) []map[string]any {
	t.Helper()
	logger.InitLogger(logging.ERROR)
	if err := database.InitDB(filepath.Join(t.TempDir(), "x-ui.db")); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { database.CloseDB() })
	for i, name := range []string{"one", "two"} {
		err := database.GetDB().Create(&model.Inbound{
			Tag: name, Enable: true, Port: 2000 + i, Protocol: model.VLESS, Remark: name,
			Settings:       `{"clients":[{"email":"` + name + `","subId":"s","enable":true,"id":"` + testUUID + `"}],"decryption":"none"}`,
			StreamSettings: stream,
		}).Error
		if err != nil {
			t.Fatal(err)
		}
	}
	service := NewSubJsonService("", "", "", strings.Join(rules, ""), NewSubService(false, "-ieo"))
	service.setOptions(options)
	body, _, err := service.GetJson("s", "server.example.com")
	if err != nil {
		t.Fatal(err)
	}
	var configs []map[string]any
	if err := json.Unmarshal([]byte(body), &configs); err != nil {
		t.Fatal(err)
	}
	for _, config := range configs {
		raw, _ := json.Marshal(config)
		decoded, err := serial.DecodeJSONConfig(strings.NewReader(string(raw)))
		if err == nil {
			_, err = decoded.Build()
		}
		if err != nil {
			t.Errorf("%s: %v\n%s", config["remarks"], err, raw)
		}
	}
	return configs
}

func dig(v any, path ...any) any {
	for _, key := range path {
		switch k := key.(type) {
		case string:
			m, _ := v.(map[string]any)
			v = m[k]
		case int:
			l, _ := v.([]any)
			if k >= len(l) {
				return nil
			}
			v = l[k]
		}
	}
	return v
}

const plainStream = `{"network":"tcp","tcpSettings":{},"security":"tls","tlsSettings":{"serverName":"a.example.com"}}`

func TestJsonFinalMask(t *testing.T) {
	config := jsonConfigs(t, plainStream, SubOptions{
		JsonFinalMask: `{"tcp":[{"type":"fragment","settings":{"packets":"tlshello","length":"100-200","delay":"10-20"}}]}`,
	})[0]
	if dig(config, "outbounds", 0, "streamSettings", "finalmask", "tcp", 0, "type") != "fragment" {
		t.Error(dig(config, "outbounds", 0, "streamSettings"))
	}
	merged := mergeFinalMask(map[string]any{"tcp": []any{"a"}, "quicParams": "own"}, map[string]any{"tcp": []any{"b"}, "quicParams": "sub"})
	if len(merged["tcp"].([]any)) != 2 || merged["quicParams"] != "own" {
		t.Error(merged)
	}
}

func TestJsonDnsAndBlockRules(t *testing.T) {
	config := jsonConfigs(t, plainStream, SubOptions{JsonDns: `{"queryStrategy":"UseIPv4","servers":["1.1.1.1"]}`},
		`[{"type":"field","outboundTag":"block","domain":["domain:ads.example"]},{"type":"field","outboundTag":"block","ip":["10.0.0.0/8"]}]`)[0]
	if dig(config, "dns", "servers", 0) != "1.1.1.1" || dig(config, "routing", "rules", 0, "outboundTag") != "block" {
		t.Error(config["dns"])
	}
}

func TestJsonExternalProxyMeta(t *testing.T) {
	configs := jsonConfigs(t, `{"network":"tcp","tcpSettings":{},"security":"tls","tlsSettings":{"serverName":"a.example.com"},"externalProxy":[
		{"forceTls":"same","dest":"a.example.com","port":443,"remark":"a","serverDescription":"Berlin","dialerProxy":"chain"},
		{"forceTls":"same","dest":"b.example.com","port":443,"remark":"b"}]}`, SubOptions{})
	if dig(configs[0], "meta", "serverDescription") != "Berlin" || dig(configs[0], "outbounds", 0, "streamSettings", "sockopt", "dialerProxy") != "chain" {
		t.Error(configs[0])
	}
	if configs[1]["meta"] != nil || dig(configs[1], "outbounds", 0, "streamSettings", "sockopt") != nil {
		t.Error("leaked to the next entry", configs[1])
	}
}

func TestJsonBalancer(t *testing.T) {
	for _, strategy := range []string{"random", "roundRobin", "leastPing", "leastLoad"} {
		t.Run(strategy, func(t *testing.T) {
			configs := jsonConfigs(t, plainStream, SubOptions{
				JsonBalancer: `{"strategy":"` + strategy + `","remarks":"Auto","weights":{"two":3}}`,
			})
			if len(configs) != 3 || configs[0]["remarks"] != "Auto" || dig(configs[0], "outbounds", 1, "tag") != "proxy-2" ||
				dig(configs[0], "routing", "rules", 0, "balancerTag") != "balancer" {
				t.Fatal(configs[0])
			}
			if strategy == "leastLoad" && dig(configs[0], "routing", "balancers", 0, "strategy", "settings", "costs", 1, "value") != 3.0 {
				t.Error(dig(configs[0], "routing", "balancers"))
			}
			// the single profiles keep their own routing
			if dig(configs[1], "routing", "rules", 0, "outboundTag") != "proxy" {
				t.Error(configs[1]["routing"])
			}
		})
	}
}
