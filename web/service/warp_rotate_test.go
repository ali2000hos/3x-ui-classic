package service

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestUpdateWarpOutbound(t *testing.T) {
	reg, err := parseWarpRegistration([]byte(`{"id":"d","token":"t","account":{"license":"l"},"config":{"client_id":"AQID",
		"interface":{"addresses":{"v4":"172.16.0.2","v6":"2606::2"}},"peers":[{"public_key":"PEER"}]}}`))
	if err != nil {
		t.Fatal(err)
	}
	template := `{"routing":{"rules":[{"outboundTag":"warp"}]},"outbounds":[{"tag":"direct","protocol":"freedom"},
		{"tag":"warp","protocol":"wireguard","settings":{"mtu":1420,"secretKey":"old","peers":[{"publicKey":"o","endpoint":"mine:2408"}]}}]}`
	out, changed, err := updateWarpOutbound(template, "NEW", &reg.Config)
	if err != nil || !changed {
		t.Fatal(changed, err)
	}
	var got map[string]any
	if err := json.Unmarshal([]byte(out), &got); err != nil {
		t.Fatal(err)
	}
	compact, _ := json.Marshal(got)
	for _, want := range []string{`"secretKey":"NEW"`, `"publicKey":"PEER"`, `"endpoint":"mine:2408"`, `"reserved":[1,2,3]`,
		`"address":["172.16.0.2/32","2606::2/128"]`, `"mtu":1420`, `"outboundTag":"warp"`, `"tag":"direct"`} {
		if !strings.Contains(string(compact), want) {
			t.Error("missing", want, string(compact))
		}
	}
	if same, changed, err := updateWarpOutbound(`{"outbounds":[]}`, "NEW", &reg.Config); err != nil || changed || same != `{"outbounds":[]}` {
		t.Fatal(same, changed, err)
	}
}

func TestParseWarpRegistrationRefused(t *testing.T) {
	if _, err := parseWarpRegistration([]byte(`{"errors":[{"code":1}]}`)); err == nil {
		t.Fatal("an error answer passed")
	}
}

func TestKeepRotatedWarp(t *testing.T) {
	template := func(key string) string {
		return `{"outbounds":[{"tag":"warp","protocol":"wireguard","settings":{"mtu":1400,"secretKey":"` + key + `"}}]}`
	}
	if got := keepRotatedWarp(template("old"), template("new"), "old"); !strings.Contains(got, `"secretKey": "new"`) {
		t.Fatal(got)
	}
	if got := keepRotatedWarp(template("mine"), template("new"), "old"); got != template("mine") {
		t.Fatal(got)
	}
}
