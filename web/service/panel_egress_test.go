package service

import (
	"net"
	"reflect"
	"strings"
	"testing"

	"github.com/mhsanaei/3x-ui/v2/logger"
	"github.com/mhsanaei/3x-ui/v2/util/json_util"
	"github.com/mhsanaei/3x-ui/v2/xray"
	"github.com/op/go-logging"
)

func TestBridgeDialerIsReused(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	if canListen(listener.Addr().String()) {
		t.Fatal("a taken port is not free")
	}
	first := make(chan byte, 1)
	go func() {
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		b := make([]byte, 1)
		_, _ = conn.Read(b)
		first <- b[0]
	}()
	dial := bridgeDialer(listener.Addr().String())
	go func() { _, _ = dial("example.com:443") }()
	if got := <-first; got != 5 {
		t.Fatalf("not a SOCKS5 greeting: %q", got)
	}
	if reflect.ValueOf(bridgeDialer(listener.Addr().String())).Pointer() != reflect.ValueOf(dial).Pointer() {
		t.Fatal("one dialer per address")
	}
}

func TestInjectPanelEgress(t *testing.T) {
	logger.InitLogger(logging.CRITICAL)
	newConfig := func() *xray.Config {
		return &xray.Config{
			InboundConfigs:  []xray.InboundConfig{{Tag: "api", Port: panelEgressPort}},
			OutboundConfigs: json_util.RawMessage(`[{"tag":"direct"},{"tag":"warp"}]`),
			RouterConfig:    json_util.RawMessage(`{"balancers":[{"tag":"bal"}],"rules":[{"type":"field","outboundTag":"direct","network":"tcp"}]}`),
		}
	}
	// the first port belongs to an inbound, the next to another process
	free := func(address string) bool { return address != loopback(panelEgressPort+1) }
	for _, tag := range []string{"", "gone"} {
		config := newConfig()
		injectPanelEgress(config, tag, free)
		if len(config.InboundConfigs) != 1 || !config.Equals(newConfig()) {
			t.Fatalf("%q changes nothing", tag)
		}
	}
	for tag, key := range map[string]string{"warp": "outboundTag", "bal": "balancerTag"} {
		config := newConfig()
		injectPanelEgress(config, tag, free)
		if len(config.InboundConfigs) != 2 || config.InboundConfigs[1].Port != panelEgressPort+2 {
			t.Fatal(tag, config.InboundConfigs)
		}
		want := `"rules":[{"` // the panel rule comes first
		routing := string(config.RouterConfig)
		first := routing[strings.Index(routing, want)+len(want)-1:]
		first = first[:strings.Index(first, "}")]
		if !strings.Contains(first, `"`+key+`":"`+tag+`"`) || !strings.Contains(first, panelEgressTag) {
			t.Fatal(routing)
		}
	}
}

func TestPanelEgressPassesPrivateRule(t *testing.T) {
	config := &xray.Config{
		OutboundConfigs: json_util.RawMessage(`[{"tag":"direct","protocol":"freedom","settings":{"firewall":[{"action":"block","ip":["geoip:private"]}]}}]`),
		RouterConfig:    json_util.RawMessage(`{"rules":[]}`),
	}
	injectPanelEgress(config, "direct", func(string) bool { return true })
	if !strings.Contains(string(config.RouterConfig), `"outboundTag":"~panel-open-direct"`) ||
		!strings.Contains(string(config.OutboundConfigs), `{"protocol":"freedom","settings":{},"tag":"~panel-open-direct"}`) {
		t.Fatal(string(config.RouterConfig), string(config.OutboundConfigs))
	}
}
