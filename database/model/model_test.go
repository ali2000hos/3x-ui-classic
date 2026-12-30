package model

import (
	"strings"
	"testing"
)

func TestIsHysteria(t *testing.T) {
	cases := []struct {
		in   Protocol
		want bool
	}{
		{Hysteria, true},
		{Hysteria2, true},
		{VLESS, false},
		{Shadowsocks, false},
		{Protocol(""), false},
		{Protocol("hysteria3"), false},
	}
	for _, c := range cases {
		if got := IsHysteria(c.in); got != c.want {
			t.Errorf("IsHysteria(%q) = %v, want %v", c.in, got, c.want)
		}
	}
}

func TestImportedHysteria2StartsTheCore(t *testing.T) {
	if got := (&Inbound{Protocol: Hysteria2, Settings: "{}", StreamSettings: "{}"}).GenXrayInboundConfig().Protocol; got != "hysteria" {
		t.Error(got)
	}
}

func TestShadowsocksOverKCPHasOneListener(t *testing.T) {
	for _, c := range []struct{ protocol, network, transport, want string }{
		{"shadowsocks", "tcp,udp", "kcp", "tcp"},
		{"shadowsocks", "udp", "kcp", "udp"},
		{"shadowsocks", "tcp,udp", "tcp", "tcp,udp"},
		{"vless", "tcp,udp", "kcp", "tcp,udp"},
	} {
		in := Inbound{Protocol: Protocol(c.protocol), Settings: `{"network":"` + c.network + `","ivCheck":false}`, StreamSettings: `{"network":"` + c.transport + `"}`}
		if got := string(in.GenXrayInboundConfig().Settings); !strings.Contains(got, `"network":"`+c.want+`"`) || !strings.Contains(got, `"ivCheck":false`) {
			t.Errorf("%+v: %s", c, got)
		}
	}
}
