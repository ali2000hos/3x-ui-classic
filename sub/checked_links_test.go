package sub

import (
	"encoding/base64"
	"github.com/mhsanaei/3x-ui/v2/database/model"
	"strings"
	"testing"
)

func TestGeneratedLinkValidation(t *testing.T) {
	good := "vless://id@example.org:443?type=grpc#example"
	vm := "vmess://" + base64.StdEncoding.EncodeToString([]byte(`{"id":"id","add":"example.org","port":"443"}`))
	if got := checkedLinks(good + "\nvless://@host:1\n" + vm); got != good+"\n"+vm {
		t.Fatal(got)
	}
	for _, bad := range []string{"vmess://e30=", "vless://user@host:65536", "vless://id@:3", "trojan://host:123", "tg://proxy?port=45", "vless://id@host:443?path=%zz", "file:///tmp", "ss://x@h:0"} {
		if validGeneratedLink(bad) {
			t.Fatal(bad)
		}
	}
}

func TestMieruSubscription(t *testing.T) {
	in := &model.Inbound{Protocol: model.Mieru, Port: 12345, Settings: `{"address":"example.org","protocol":"UDP","clients":[{"email":"first","password":"one-two-three"},{"email":"second","password":"second-pass-test"}]}`}
	svc := SubService{}
	l := svc.getLink(in, "first")
	if !strings.HasPrefix(l, "mierus://first:") || strings.Contains(l, "second") || checkedLinks(l) != l || svc.getLink(in, "other") != "" {
		t.Fatal("subscription mismatch")
	}
	for _, bad := range []string{strings.Replace(l, "UDP", "SCTP", 1), strings.Replace(l, "12345&", "99999&", 1), l + "&port=4400"} {
		if validGeneratedLink(bad) {
			t.Fatal("invalid link accepted")
		}
	}
}
