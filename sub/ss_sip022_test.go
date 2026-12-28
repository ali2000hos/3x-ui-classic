package sub

import (
	"github.com/mhsanaei/3x-ui/v2/database/model"
	"strings"
	"testing"
)

func TestSIP022Encoding(t *testing.T) {
	ib := &model.Inbound{Protocol: model.Shadowsocks, Listen: "2001:db8::1", Port: 443, Settings: `{"method":"2022-blake3-aes-128-gcm","password":"a+/=","clients":[{"email":"bob","password":"b+/="}]}`, StreamSettings: `{"network":"tcp"}`}
	s := NewSubService(false, "-ieo")
	s.sip022 = false
	legacy := s.genShadowsocksLink(ib, "bob")
	s.sip022 = true
	got := s.genShadowsocksLink(ib, "bob")
	if !strings.HasPrefix(got, "ss://2022-blake3-aes-128-gcm:a%2B%2F%3D:b%2B%2F%3D@[2001:db8::1]:443") || legacy == got || legacy == "" {
		t.Fatal(got, legacy)
	}
}
