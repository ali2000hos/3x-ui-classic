package service

import (
	"encoding/json"
	"errors"
	"sync"

	"github.com/mhsanaei/3x-ui/v2/database"
	"github.com/mhsanaei/3x-ui/v2/database/model"
	"github.com/mhsanaei/3x-ui/v2/logger"
	"github.com/mhsanaei/3x-ui/v2/tuic"
)

func checkTUIC(settings string) error {
	var raw struct{ Clients []json.RawMessage }
	if err := json.Unmarshal([]byte(settings), &raw); err != nil {
		return err
	}
	inst, ok := tuic.ConfiguredInstanceFromInbound(&model.Inbound{Protocol: model.TUIC, Settings: settings})
	if !ok || len(inst.Clients) != len(raw.Clients) {
		return errors.New("TUIC clients require a UUID and a password")
	}
	if inst.Certificate == "" || inst.PrivateKey == "" {
		return errors.New("TUIC requires a TLS certificate and private key")
	}
	for _, c := range inst.Clients {
		if err := tuic.ValidateRelayEmail(c.Email); err != nil {
			return err
		}
	}
	return tuic.ValidateClients(inst.Clients)
}

// checkTUICServer refuses settings the listener could not start with. Like the core's own
// check it leaves an inbound that is already broken editable.
func checkTUICServer(old, inbound *model.Inbound) error {
	test := func(in *model.Inbound) error {
		inst, _ := tuic.ConfiguredInstanceFromInbound(in)
		_, err := tuic.NewServer(inst, nil)
		return err
	}
	err := test(inbound)
	if err != nil && old != nil && test(old) != nil {
		return nil
	}
	return err
}

// Both the live API and a full restart use the same local Trojan relay. Xray
// remains the sole source of accounting deltas for these clients.
func tuicRelay(in model.Inbound) (*model.Inbound, error) {
	inst, ok := tuic.InstanceFromInbound(&in)
	if !ok {
		return nil, errors.New("cannot parse TUIC settings")
	}
	emails := make([]string, 0, len(inst.Clients))
	for _, c := range inst.Clients {
		emails = append(emails, c.Email)
	}
	data, err := tuic.RelayInboundSettings(emails, 0)
	if err != nil {
		return nil, err
	}
	if in.Port, err = relayPort(&in); err != nil {
		return nil, err
	}
	in.Protocol = model.Trojan
	in.Listen = "127.0.0.1"
	in.Settings = string(data)
	in.StreamSettings = "{}"
	return &in, nil
}

var tuicLifecycle struct {
	sync.Mutex
	open bool
}

func OpenTUIC() { tuicLifecycle.Lock(); defer tuicLifecycle.Unlock(); tuicLifecycle.open = true }
func StopTUIC() {
	tuicLifecycle.Lock()
	defer tuicLifecycle.Unlock()
	tuicLifecycle.open = false
	tuic.GetManager().StopAll()
}

func ReconcileTUIC() {
	tuicLifecycle.Lock()
	defer tuicLifecycle.Unlock()
	if m, e := Cores(); e == nil && m.Maintenance("tuic") {
		tuic.GetManager().StopAll()
		return
	}
	if !tuicLifecycle.open {
		return
	}
	var inbounds []model.Inbound
	if err := database.GetDB().Preload("ClientStats").Where("protocol = ? AND enable = ?", model.TUIC, true).Find(&inbounds).Error; err != nil {
		logger.Warning("tuic:", err)
		return
	}
	var desired []tuic.Instance
	for _, in := range inbounds {
		inst, ok := tuic.InstanceFromInbound(&in)
		if !ok {
			continue
		}
		disabled := map[string]bool{}
		for _, c := range in.ClientStats {
			disabled[c.Email] = !c.Enable
		}
		active := inst.Clients[:0]
		var emails []string
		for _, c := range inst.Clients {
			if disabled[c.Email] {
				continue
			}
			active = append(active, c)
			emails = append(emails, c.Email)
		}
		if len(active) == 0 {
			continue
		}
		inst.Clients = active
		var err error
		if inst.RelayPort, err = relayPort(&in); err != nil {
			logger.Warning("tuic:", err)
			continue
		}
		tuic.ManagedRelayGate(inst.RelayPort).Set(inst.Id, emails)
		desired = append(desired, inst)
	}
	tuic.GetManager().Reconcile(desired)
	// Xray bills these clients. Draining the listener's own counters releases revoked users.
	tuic.GetManager().CollectClientTraffic()
}
