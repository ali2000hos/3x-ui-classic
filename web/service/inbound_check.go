package service

import (
	"encoding/json"

	"github.com/mhsanaei/3x-ui/v2/database/model"
	"github.com/mhsanaei/3x-ui/v2/util/common"
	"github.com/mhsanaei/3x-ui/v2/util/xraycompat"
	"github.com/mhsanaei/3x-ui/v2/xray"
)

// engine names the program that holds a protocol's listener, empty for Xray.
func engine(protocol model.Protocol) model.Protocol {
	switch protocol {
	case model.SingBox, model.Mieru, model.TrustTunnel, model.TUIC, model.MTProto, model.AmneziaWG:
		return protocol
	}
	return ""
}

// checkInboundLoads refuses an inbound the core would not load: saved, it would keep the
// core from starting the next time. old is nil for a new inbound.
func checkInboundLoads(old, inbound *model.Inbound) error {
	// each engine drops its listener on its own schedule, so the old one could outlive the switch
	if old != nil && engine(old.Protocol) != engine(inbound.Protocol) {
		return common.NewError("create a separate inbound to change engine")
	}
	if inbound.Protocol == model.SingBox {
		return checkSingServer(old, inbound)
	}
	if inbound.Protocol == model.Mieru {
		return checkTrustServer(inbound)
	}
	if inbound.Protocol == model.TrustTunnel {
		if err := checkTrustServer(inbound); err != nil {
			return err
		}
		var cfg trustConfig
		if err := json.Unmarshal([]byte(inbound.Settings), &cfg); err != nil {
			return err
		}
		id := 0
		if old != nil {
			id = old.Id
		}
		taken, err := (&InboundService{}).checkPortExist(bindAddr{listen: "127.0.0.1"}, cfg.MetricsPort, id, transportTCP)
		if err != nil {
			return err
		}
		if taken {
			return common.NewError("TrustTunnel management port already reserved")
		}
		return nil
	}
	if hasRelay(inbound) {
		if _, err := relayPort(inbound); err != nil {
			return err
		}
	}
	if inbound.Protocol == model.TUIC {
		if err := checkTUICServer(old, inbound); err != nil {
			return err
		}
	}
	template, err := (&SettingService{}).GetXrayConfigTemplate()
	if err != nil {
		return err
	}
	return inboundLoads(xray.GetBinaryPath(), template, old, inbound)
}

func inboundLoads(binary, template string, old, inbound *model.Inbound) error {
	test := func(candidate *model.Inbound) error {
		config := &xray.Config{}
		if err := json.Unmarshal([]byte(template), config); err != nil {
			return nil // not this inbound's fault
		}
		dropLegacyReverse(config)
		config.LogConfig = confineLogPaths(config.LogConfig)
		if candidate != nil && !candidate.OutsideXray() {
			generated, err := generatedInbound(*candidate, true)
			if err != nil {
				return err
			}
			config.InboundConfigs = append(config.InboundConfigs, *generated)
		}
		converted, err := (&awgPlan{}).transform(config.OutboundConfigs)
		if err != nil {
			return err
		}
		config.OutboundConfigs = converted
		config.OutboundConfigs = xraycompat.Outbounds(config.OutboundConfigs)
		if err := applyPanelLua(config); err != nil {
			return err
		}
		data, err := json.Marshal(config)
		if err != nil {
			return err
		}
		return xray.TestConfig(binary, data)
	}
	err := test(inbound)
	// an inbound that was already refused stays editable, and so does everything
	// when the rest of the config is what the core refuses
	if err == nil || test(old) != nil {
		return nil
	}
	return common.NewError("xray refuses this inbound:", err)
}
