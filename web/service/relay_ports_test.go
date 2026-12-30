package service

import (
	"fmt"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mhsanaei/3x-ui/v2/database"
	"github.com/mhsanaei/3x-ui/v2/database/model"
	"github.com/mhsanaei/3x-ui/v2/xray"
)

func TestRelayPorts(t *testing.T) {
	if err := database.InitDB(filepath.Join(t.TempDir(), "relay.db")); err != nil {
		t.Fatal(err)
	}
	defer database.CloseDB()
	db := database.GetDB()
	_, _, cert, key := writeTestPair(t, t.TempDir(), "example.org")
	awg := func(email string) string {
		settings, err := prepareAWG("", `{"server":{"subnetIp":"10.8.2.0","subnetCidr":24},"clients":[{"email":"`+email+`","enable":true}]}`)
		if err != nil {
			t.Fatal(err)
		}
		return settings
	}
	if !hasRelay(&model.Inbound{Protocol: model.AmneziaWG, Settings: awg("a")}) || hasRelay(&model.Inbound{Protocol: model.AmneziaWG, Settings: `{"server":{"kernelMode":true}}`}) {
		t.Fatal("only the embedded AmneziaWG has a relay")
	}
	create := func(id int, protocol model.Protocol, enable bool, listen string, port int, settings string) *model.Inbound {
		t.Helper()
		in := &model.Inbound{Id: id, Protocol: protocol, Enable: enable, Listen: listen, Port: port, Settings: settings, Tag: fmt.Sprintf("inbound-t%d", id)}
		if err := db.Create(in).Error; err != nil {
			t.Fatal(err)
		}
		return in
	}
	quic := func(n int) string { return tuicSettings(cert, key, fmt.Sprintf("tuic-%d", n)) }
	// neither a disabled inbound, nor UDP, nor another address moves a relay that works
	create(5, model.TUIC, false, "", 20005, quic(5))
	create(1005, model.TUIC, true, "", 64005, quic(1005))
	create(6, model.TUIC, true, "", 20006, quic(6))
	create(20, model.VLESS, true, "192.0.2.1", 64006, `{"clients":[]}`)
	// two pairs share the port of their id
	create(1, model.TUIC, true, "", 4001, quic(1))
	create(1001, model.TUIC, true, "", 5001, quic(1001))
	create(2, model.TUIC, true, "", 20002, quic(2))
	create(41, model.AmneziaWG, true, "", 30041, awg("awg"))
	create(476, model.AmneziaWG, true, "", 30476, awg("awg2"))
	// and other listeners are on the port of 7, 8, 9, 10 and 11
	create(21, model.VLESS, true, "", 64007, `{"clients":[]}`)
	create(22, model.MTProto, true, "", 20022, `{"routeThroughXray":true,"routeXrayPort":64008,"clients":[]}`)
	create(42, model.AmneziaWG, true, "", 65142, awg("awg3")) // its relay takes UDP too
	create(23, model.TrustTunnel, true, "", 20023, `{"MetricsPort":64009}`)
	(&SettingService{}).saveSetting("webPort", "64010")
	(&SettingService{}).saveSetting("xrayTemplateConfig", `{"inbounds":[{"tag":"own","listen":"127.0.0.1","port":64011,"protocol":"socks"}],"outbounds":[]}`)
	for id := 7; id <= 11; id++ {
		create(id, model.TUIC, true, "", 20000+id, quic(id))
	}

	relays := func() map[string]int {
		t.Helper()
		cfg, err := (&XrayService{}).buildXrayConfig()
		if err != nil {
			t.Fatal(err)
		}
		ports, used := map[string]int{}, map[int]string{64010: "the panel", 64009: "TrustTunnel"}
		for _, in := range cfg.InboundConfigs {
			if string(in.Listen) == `"192.0.2.1"` {
				continue
			}
			if used[in.Port] != "" {
				t.Errorf("%s and %s both listen on %d", used[in.Port], in.Tag, in.Port)
			}
			ports[in.Tag], used[in.Port] = in.Port, in.Tag
		}
		return ports
	}
	first := relays()
	for tag, want := range map[string]int{"inbound-t1005": 64005, "inbound-t6": 64006, "inbound-t1": 64001, "inbound-t2": 64002, "inbound-t41": 65141} {
		if first[tag] != want {
			t.Errorf("%s moved from %d to %d", tag, want, first[tag])
		}
	}
	if first["inbound-t42"] == 65142 {
		t.Error("an AmneziaWG relay shares its UDP port with the inbound's own listener")
	}
	for _, in := range []*model.Inbound{{Id: 1001, Protocol: model.TUIC}, {Id: 476, Protocol: model.AmneziaWG}} {
		if port, err := relayPort(in); err != nil || port != first[fmt.Sprintf("inbound-t%d", in.Id)] {
			t.Errorf("the listener of %d asks on %d, the core has %v", in.Id, port, first)
		}
	}

	// while the core runs, neither a deleted nor a new neighbour moves a relay
	db.Delete(&model.Inbound{}, 1)
	create(2001, model.TUIC, true, "", 6001, quic(2001))
	if port, err := relayPort(&model.Inbound{Id: 2001, Protocol: model.TUIC}); err != nil || port == 0 {
		t.Fatal(err)
	}
	for tag, port := range relays() {
		if was, ok := first[tag]; ok && was != port {
			t.Errorf("%s moved from %d to %d under a running core", tag, was, port)
		}
	}

	// nor can another listener take its port
	moved := first["inbound-t1001"]
	taker := &model.Inbound{Enable: true, Protocol: model.VLESS, Port: moved, Settings: `{"clients":[]}`}
	if err := checkNewSocket(taker, nil); err == nil || !strings.Contains(err.Error(), "#1001") {
		t.Error("a new inbound took a relay's port:", err)
	}
	udp := &model.Inbound{Enable: true, Protocol: model.TUIC, Port: first["inbound-t41"], Settings: quic(99)}
	if checkNewSocket(udp, nil) == nil {
		t.Error("a UDP listener took the port of an AmneziaWG relay")
	}
	if udp.Port = moved; checkRelayPorts(udp) != nil {
		t.Error("a TUIC relay has no UDP side")
	}
	// kernel mode has no relay until the edit that turns it off is checked
	kernel := create(43, model.AmneziaWG, true, "", 30043, strings.Replace(awg("awg4"), `"server": {`, `"server": {"kernelMode": true,`, 1))
	if hasRelay(kernel) {
		t.Fatal("not in kernel mode")
	}
	if port, err := relayPort(&model.Inbound{Id: 43, Protocol: model.AmneziaWG, Enable: true, Port: 30043, Settings: awg("awg4")}); err != nil || port == 0 {
		t.Error("kernel mode cannot be turned off:", err)
	}
	config := func(tag string) *xray.Config {
		return &xray.Config{InboundConfigs: []xray.InboundConfig{
			{Tag: tag, Listen: []byte(`"127.0.0.1"`), Port: moved, Protocol: "trojan"},
			{Tag: "own", Listen: []byte(`"127.0.0.1"`), Port: moved, Protocol: "socks"},
		}}
	}
	if preflightListeners(config("inbound-t1001"), config("inbound-t1001")) == nil {
		t.Error("the template took a relay's port")
	}
	alone := config("by hand")
	alone.InboundConfigs = alone.InboundConfigs[:1]
	if err := preflightListeners(alone, alone); err != nil {
		t.Error("a relay was taken for a stranger on its own port:", err)
	}

	// a full range is refused instead of shared
	full := []*model.Inbound{}
	for id := 1; id <= 1001; id++ {
		full = append(full, &model.Inbound{Id: id, Enable: true, Protocol: model.TUIC})
	}
	if ports := assignRelayPorts(full, map[int]transportBits{}, nil); len(ports) != 1000 || ports[1001] != 0 {
		t.Error(len(ports), ports[1001])
	}
}

func TestDeletedInboundFreesItsRelayPort(t *testing.T) {
	relayPorts.db, relayPorts.held = database.GetDB(), map[int]int{1001: 64001}
	defer releaseRelayPorts()
	dropRelayPort(1001)
	if owner := relayPortOwner(64001); owner != 0 {
		t.Fatal("still held by", owner)
	}
}
