package sub

import (
	"github.com/mhsanaei/3x-ui/v2/database/model"
	"net/url"
	"testing"
)

func TestTUICLink(t *testing.T) {
	in := model.Inbound{Protocol: model.TUIC, Port: 443, Listen: "2001:db8::1", Settings: `{"sni":"example.com","clients":[{"email":"a","id":"bd01b06a-f7ce-4a43-8734-ad4c43c442f1","password":"pa@ss?"}]}`}
	service := SubService{}
	u, err := url.Parse(service.genTUICLink(&in, "a"))
	if err != nil {
		t.Fatal(err)
	}
	password, ok := u.User.Password()
	if !ok || password != "pa@ss?" || u.Host != "[2001:db8::1]:443" || u.Query().Get("sni") != "example.com" {
		t.Fatal("link did not round-trip")
	}
}
