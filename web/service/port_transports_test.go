package service

import (
	"path/filepath"
	"testing"

	"github.com/mhsanaei/3x-ui/v2/database"
	"github.com/mhsanaei/3x-ui/v2/database/model"
)

func TestInboundTransports(t *testing.T) {
	const tcp, udp, both = transportTCP, transportUDP, transportTCP | transportUDP
	for _, c := range []struct {
		protocol, stream, settings string
		want                       transportBits
	}{
		{"vless", `{"network":"tcp"}`, `{}`, tcp},
		{"vless", `{"network":"kcp"}`, `{}`, udp},
		{"vless", `{"network":"xhttp","security":"tls","tlsSettings":{"alpn":["h3"]}}`, `{}`, udp},
		{"vless", `{"network":"xhttp","security":"tls","tlsSettings":{"alpn":["h2","h3"]}}`, `{}`, tcp},
		{"hysteria", ``, `{}`, udp},
		{"wireguard", ``, `{}`, udp},
		{"shadowsocks", `{"network":"tcp"}`, `{"network":"tcp,udp"}`, both},
		{"shadowsocks", `{"network":"tcp"}`, `{"network":"udp"}`, udp},
		{"tunnel", ``, `{"allowedNetwork":"tcp"}`, tcp},
		{"mixed", ``, `{"udp":true}`, both},
		{"http", ``, `{}`, tcp},
	} {
		got := inboundTransports(&model.Inbound{Protocol: model.Protocol(c.protocol), StreamSettings: c.stream, Settings: c.settings})
		if got != c.want {
			t.Error(c.protocol, c.stream, c.settings, "=", got, "want", c.want)
		}
	}
}

func TestTcpAndUdpShareAPort(t *testing.T) {
	s := &InboundService{}
	if err := database.InitDB(filepath.Join(t.TempDir(), "x.db")); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { database.CloseDB() })
	first := &model.Inbound{Tag: "inbound-443", Port: 443, Protocol: "vless", StreamSettings: `{"network":"tcp"}`, Settings: `{}`}
	if err := database.GetDB().Create(first).Error; err != nil {
		t.Fatal(err)
	}
	if taken, err := s.checkPortExist(bindAddr{}, 443, 0, transportTCP); err != nil || !taken {
		t.Fatal("a second TCP listener was allowed", err)
	}
	if taken, err := s.checkPortExist(bindAddr{}, 443, 0, transportUDP); err != nil || taken {
		t.Fatal("UDP next to TCP was refused", err)
	}
	if tag, err := s.freeTag("inbound-443", 0); err != nil || tag != "inbound-443-2" {
		t.Fatal(tag, err)
	}
	if tag, err := s.freeTag("inbound-443", first.Id); err != nil || tag != "inbound-443" {
		t.Fatal(tag, err)
	}
}
