package service

import (
	"github.com/mhsanaei/3x-ui/v2/database/model"
	"github.com/mhsanaei/3x-ui/v2/internal/amneziawgkern"
	"testing"
)

func TestKernelPlanHasNoCoreRelay(t *testing.T) {
	raw := `{"server":{"kernelMode":true,"subnetIp":"10.8.2.0","subnetCidr":24},"clients":[{"email":"on","enable":true}]}`
	settings, err := prepareAWG("", raw)
	if err != nil {
		t.Fatal(err)
	}
	ib := &model.Inbound{Id: 42, Tag: "awg", Enable: true, Protocol: model.AmneziaWG, Settings: settings, Port: 23456}
	relay, d, err := awgInbound(ib)
	if err != nil || relay != nil || d == nil || !d.Instance.KernelMode {
		t.Fatal("kernel selection", err)
	}
	if err := amneziawgkern.ValidatePeerSubnets(d.Instance); err != nil {
		t.Fatal(err)
	}
	t0, clients := kernelTraffic(d.Instance, []amneziawgkern.Delta{{PublicKey: d.Instance.Peers[0].PublicKey, Up: 2, Down: 4}, {PublicKey: "stale", Up: 12}})
	if t0.Tag != "awg" || t0.Up != 2 || t0.Down != 4 || len(clients) != 1 || clients[0].Email != "on" || clients[0].InboundId != 42 {
		t.Fatal("incorrect peer totals")
	}
}
