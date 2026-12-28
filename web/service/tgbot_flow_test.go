package service

import (
	"testing"

	"github.com/mhsanaei/3x-ui/v2/database/model"
)

func TestBotFlowChoice(t *testing.T) {
	for _, c := range []struct {
		protocol model.Protocol
		stream   string
		want     bool
	}{
		{model.VLESS, `{"network":"tcp","security":"reality"}`, true},
		{model.VLESS, `{"network":"tcp","security":"tls"}`, true},
		{model.VLESS, `{"network":"tcp","security":"none"}`, false},
		{model.VLESS, `{"network":"ws","security":"tls"}`, false},
		{model.Trojan, `{"network":"tcp","security":"tls"}`, false},
		{model.VLESS, ``, false},
	} {
		if got := inboundCanEnableTlsFlow(&model.Inbound{Protocol: c.protocol, StreamSettings: c.stream}); got != c.want {
			t.Error(c.protocol, c.stream, got)
		}
	}
	if flow, ok := draftFlow("none"); !ok || flow != "" {
		t.Error("none", flow, ok)
	}
	if _, ok := draftFlow(`x","enable":false,"a":"`); ok {
		t.Error("unknown flow accepted")
	}
}
