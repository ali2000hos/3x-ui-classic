package service

import (
	"bytes"
	"fmt"
	"github.com/mhsanaei/3x-ui/v2/internal/amneziawgnet"
	"github.com/mhsanaei/3x-ui/v2/internal/util/wireguard"
	"testing"
)

func TestAWGBridge(t *testing.T) {
	key, _, err := wireguard.GenerateWireguardKeypair()
	if err != nil {
		t.Fatal(err)
	}
	_, pub, err := wireguard.GenerateWireguardKeypair()
	if err != nil {
		t.Fatal(err)
	}
	raw := []byte(fmt.Sprintf(`[{"protocol":"freedom","tag":"direct"},{"protocol":"amneziawg","tag":"wg","settings":{"mtu":1420,"secretKey":"%s","address":["10.8.0.2/32"],"jc":4,"jmin":40,"jmax":100,"s1":15,"s2":80,"s3":12,"s4":12,"h1":"100-800","h2":"900-1600","h3":"1700-2400","h4":"2500-3200","peers":[{"publicKey":"%s","allowedIPs":["0.0.0.0/0","::/0"],"endpoint":"203.0.113.7:51820","keepAlive":25}]}}]`, key, pub))
	var plan awgPlan
	out, err := plan.transform(raw)
	if err != nil {
		t.Fatal(err)
	}
	pass := []byte(amneziawgnet.SocksPassword())
	if len(plan.out) != 1 || bytes.Contains(out, []byte(key)) || !bytes.Contains(out, pass) || bytes.Contains(redactAWG(out), pass) || !bytes.Contains(out, []byte("direct")) {
		t.Fatal("wrong bridge, leaked key, or changed unrelated outbound")
	}
	if _, err := (&awgPlan{}).transform(bytes.Replace(raw, []byte(key), []byte("invalid"), 1)); err == nil {
		t.Fatal("invalid key accepted")
	}
}
