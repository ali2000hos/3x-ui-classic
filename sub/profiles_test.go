package sub

import (
	"encoding/json"
	"github.com/mhsanaei/3x-ui/v2/util/json_util"
	"github.com/mhsanaei/3x-ui/v2/web/entity"
	"strings"
	"testing"
)

func TestMultipleSubscriptionProfiles(t *testing.T) {
	s := NewSubJsonService("", "", "", "", NewSubService(false, ""))
	s.setOptions(SubOptions{JsonProfiles: `[{"name":"east","inbounds":["A","B"],"strategy":"leastLoad","weights":{"A":3},"rules":[{"outboundTag":"block","domain":["example.org"]}]},{"name":"all","strategy":"roundRobin"},{"name":"skip","strategy":"random","inbounds":["A"]},{"name":"custom","dns":{"servers":["192.0.2.1"]}}]`})
	var members []balancerMember
	for _, tag := range []string{"A", "B", "C"} {
		members = append(members, balancerMember{tag, json_util.RawMessage(`{"outbounds":[{"tag":"proxy","protocol":"freedom","label":"` + tag + `"}]}`)})
	}
	got := s.profileConfigs(members)
	if len(got) != 2 || !strings.Contains(string(got[0]), "example.org") || strings.Contains(string(got[1]), "example.org") || strings.Contains(string(got[0]), `"C"`) || !strings.Contains(string(got[1]), `"C"`) || !strings.Contains(string(got[0]), `"value": 3`) {
		t.Fatalf("%s", got)
	}
	cfg, _ := json.Marshal(s.profiles[3].apply(s).configJson)
	orig, _ := json.Marshal(s.configJson)
	if !strings.Contains(string(cfg), "192.0.2.1") || strings.Contains(string(orig), "192.0.2.1") {
		t.Fatal("DNS leaked across profiles")
	}
	for _, invalid := range []string{`[{"name":"x","source":"http://example.org"}]`, `[{"name":"x","dns":{"Script":"a.lua"}}]`, `[{"name":"x","rules":[{"outboundTag":"oops","domain":["x"]}]}]`, `[{"name":"x"},{"name":"x"}]`} {
		if _, err := entity.ParseSubProfiles(invalid); err == nil {
			t.Error(invalid)
		}
	}
}
