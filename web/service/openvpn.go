package service

import (
	"encoding/json"

	"github.com/mhsanaei/3x-ui/v2/openvpn"
	"github.com/mhsanaei/3x-ui/v2/util/json_util"
	"github.com/mhsanaei/3x-ui/v2/xray"
)

// The authenticated bridge and its userspace VPN sessions belong to this panel.
var panelOpenVPN openvpn.Manager

// Keep profiles in the administrator's template. Xray sees only local bridge
// credentials. The caller must release unused candidates on every return path.
func (s *XrayService) prepareXrayConfig(awg *awgPlan) (*xray.Config, *openvpn.Plan, error) {
	if needRestart, _, _ := s.inboundService.AddTraffic(nil, nil); needRestart {
		s.SetToNeedRestart() // the cutoff is stored now, so it must survive a build or start that fails
	}
	cfg, err := s.buildAWGConfig(awg)
	if err != nil {
		return nil, nil, err
	}
	out, plan, err := panelOpenVPN.Transform(json.RawMessage(cfg.OutboundConfigs))
	if err != nil {
		return nil, nil, err
	}
	cfg.OutboundConfigs = json_util.RawMessage(out)
	return cfg, plan, nil
}

func startWithOpenVPN(plan *openvpn.Plan) error {
	if err := p.Start(); err != nil {
		panelOpenVPN.Apply(nil)
		return err
	}
	panelOpenVPN.Apply(plan)
	return nil
}
