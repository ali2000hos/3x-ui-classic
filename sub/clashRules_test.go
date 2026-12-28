package sub

import (
	"fmt"
	"testing"

	"github.com/mhsanaei/3x-ui/v2/logger"
	"github.com/op/go-logging"
)

func TestMergeClashRules(t *testing.T) {
	logger.InitLogger(logging.ERROR)
	merge := func(text string) map[string]any {
		config := map[string]any{
			"proxies":      []map[string]any{{"name": "a"}},
			"proxy-groups": []map[string]any{{"name": "PROXY"}},
			"rules":        []any{"MATCH,PROXY"},
		}
		mergeClashRules(config, text)
		return config
	}
	for text, want := range map[string]string{
		"": "[MATCH,PROXY]",
		"GEOIP,IR,DIRECT\n# note\nDOMAIN-SUFFIX,ir,DIRECT": "[GEOIP,IR,DIRECT DOMAIN-SUFFIX,ir,DIRECT MATCH,PROXY]",
		"GEOIP,IR,DIRECT":                      "[GEOIP,IR,DIRECT MATCH,PROXY]",
		"- GEOIP,IR,DIRECT\n- MATCH,DIRECT":    "[GEOIP,IR,DIRECT MATCH,DIRECT]",
		"rules:\n  - GEOIP,IR,DIRECT\n bad: [": "[MATCH,PROXY]",
		"GEOIP,IR,DIRECT # iran":               "[GEOIP,IR,DIRECT MATCH,PROXY]",
	} {
		if got := fmt.Sprint(merge(text)["rules"]); got != want {
			t.Errorf("%q: %s", text, got)
		}
	}
	merge("proxy-groups: [{name: [a], type: select}]") // must not panic
	config := merge("proxies: []\ndns:\n  enable: true\nproxy-groups:\n  - {name: IR, type: select, proxies: [DIRECT]}\nrules:\n  - GEOIP,IR,IR")
	if fmt.Sprint(config["rules"]) != "[GEOIP,IR,IR MATCH,PROXY]" || config["dns"] == nil ||
		len(config["proxy-groups"].([]any)) != 2 || len(config["proxies"].([]map[string]any)) != 1 {
		t.Error(config)
	}
}
