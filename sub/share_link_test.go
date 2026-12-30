package sub

import (
	"encoding/json"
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

	hy := &model.Inbound{Remark: "h", Protocol: model.Hysteria, Port: 443, Listen: "203.0.113.7",
		Settings: `{"version":2,"clients":[{"auth":"au","email":"a"}]}`, StreamSettings: `{"network":"hysteria","security":"tls","tlsSettings":{}}`}
	if links := clientShareLinks(hy, "a", "host"); len(links) != 1 || !strings.Contains(links[0].Link, "@203.0.113.7:443") {
		t.Fatalf("%+v", links)
	}
}

// A Hysteria2 password may hold anything; the ones that already worked keep their exact link.
func TestHysteriaLinkAuth(t *testing.T) {
	for auth, want := range map[string]string{
		"au": "au", "a:b": "a:b", ":b": ":b", "a:b:c": "a:b%3Ac", "p@ss": "p%40ss", "a+b": "a+b", "a!$&'()*,;=b": "a%21$&%27%28%29%2A,;=b",
		"abc/def": "abc%2Fdef", "a b": "a%20b", "a#b": "a%23b", "a?b": "a%3Fb", "50%": "50%25", "a%41": "a%2541",
	} {
		clients, _ := json.Marshal(map[string]any{"version": 2, "clients": []any{map[string]any{"auth": auth, "email": "a"}}})
		for _, proxy := range []string{"", `,"externalProxy":[{"dest":"203.0.113.7","port":443}]`} {
			in := &model.Inbound{Remark: "h", Protocol: model.Hysteria, Port: 443, Listen: "203.0.113.7",
				Settings: string(clients), StreamSettings: `{"network":"hysteria","security":"tls","tlsSettings":{}` + proxy + `}`}
			link := NewSubService(false, "-ieo").safeLink(in, "a")
			if !strings.HasPrefix(link, "hysteria2://"+want+"@203.0.113.7:443?") {
				t.Errorf("%q: %q", auth, link)
			}
		}
	}
}
