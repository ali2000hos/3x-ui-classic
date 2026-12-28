package service

import (
	"encoding/json"
	"testing"

	"github.com/mhsanaei/3x-ui/v2/xray"

	"github.com/xtls/xray-core/infra/conf"
)

func TestRepeatedRuleTagsReachTheCoreOnce(t *testing.T) {
	config := &xray.Config{RouterConfig: []byte(`{"rules":[
		{"ruleTag":"a","network":"tcp","outboundTag":"direct"},
		{"ruleTag":"a","network":"udp","outboundTag":"direct"},
		{"RuleTag":"a","port":"53","outboundTag":"direct"},
		{"ruleTag":"b","port":"80","outboundTag":"direct"}]}`)}
	dropRepeatedRuleTags(config)
	var router conf.RouterConfig
	if err := json.Unmarshal(config.RouterConfig, &router); err != nil {
		t.Fatal(err)
	}
	built, err := router.Build()
	if err != nil {
		t.Fatal(err)
	}
	var tags []string
	for _, rule := range built.Rule {
		tags = append(tags, rule.RuleTag)
	}
	if len(tags) != 4 || tags[0] != "a" || tags[1] != "" || tags[2] != "" || tags[3] != "b" {
		t.Errorf("%q", tags)
	}
}
