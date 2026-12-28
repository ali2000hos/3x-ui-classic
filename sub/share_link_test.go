package sub

import (
	"strings"
	"testing"

	"github.com/mhsanaei/3x-ui/v2/database/model"
)

func TestClientShareLinks(t *testing.T) {
	testDB(t)
	inbound := &model.Inbound{Remark: "in", Protocol: model.VLESS, Port: 443,
		Settings:       `{"clients":[{"id":"a-id","email":"a"},{"id":"b-id","email":"b"}],"encryption":"none"}`,
		StreamSettings: `{"network":"tcp","security":"none","externalProxy":[{"forceTls":"same","dest":"x","port":1,"remark":"one"},{"forceTls":"same","dest":"y","port":2,"remark":"two"}]}`}
	links := clientShareLinks(inbound, "", "host")
	if len(links) != 4 || links[3].Email != "b" || links[3].Remark != "in-b-two" || !strings.HasPrefix(links[3].Link, "vless://b-id@y:2?") {
		t.Fatalf("%+v", links)
	}
	if got := clientShareLinks(inbound, "nobody", "host"); len(got) != 0 {
		t.Fatalf("%+v", got)
	}

	vmess := &model.Inbound{Remark: "v", Protocol: model.VMESS, Port: 80,
		Settings: `{"clients":[{"id":"a-id","email":"a"}]}`, StreamSettings: `{"network":"tcp","security":"none"}`}
	if links := clientShareLinks(vmess, "a", "host"); len(links) != 1 || links[0].Remark != "v-a" {
		t.Fatalf("%+v", links)
	}
}
