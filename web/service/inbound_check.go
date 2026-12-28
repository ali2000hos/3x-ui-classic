package service

import (
	"encoding/json"

	"github.com/mhsanaei/3x-ui/v2/database/model"
	"github.com/mhsanaei/3x-ui/v2/util/common"
	"github.com/mhsanaei/3x-ui/v2/util/xraycompat"
	"github.com/mhsanaei/3x-ui/v2/xray"
)

// checkInboundLoads refuses an inbound the core would not load: saved, it would keep the
// core from starting the next time. old is nil for a new inbound.
func checkInboundLoads(old, inbound *model.Inbound) error {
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
			generated, err := generatedInbound(*candidate)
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
