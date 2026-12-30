package service

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/mhsanaei/3x-ui/v2/coremgr"
	"github.com/mhsanaei/3x-ui/v2/database"
	"github.com/mhsanaei/3x-ui/v2/database/model"
	"github.com/mhsanaei/3x-ui/v2/internal/amneziawg"
	"github.com/mhsanaei/3x-ui/v2/xray"
)

// An older form that knows nothing about VPN routing cannot clear it.
func prepareInboundVPN(old, in *model.Inbound) error {
	if in.ClearVPN {
		in.ClearVPN = false
		in.VPNProfile = ""
		return nil
	}
	if old != nil && in.VPNProfile == "" {
		in.VPNProfile = old.VPNProfile
	}
	if in.VPNProfile == "" {
		return nil
	}
	if in.Protocol == model.AmneziaWG {
		if err := checkVPNDatapath(in); err != nil {
			return err
		}
	} else if in.Protocol != model.SingBox && in.OutsideXray() {
		return errors.New("VPN routing needs an Xray or sing-box listener")
	}
	if old != nil && in.VPNProfile == old.VPNProfile {
		return nil
	}
	m, err := Cores()
	if err != nil {
		return err
	}
	if err = m.ValidateVPNRoute(in.VPNProfile); err != nil {
		return err
	}
	if in.Protocol != model.SingBox {
		raw, err := (&SettingService{}).GetXrayConfigTemplate()
		if err != nil {
			return err
		}
		return validateVPNTemplate(raw)
	}
	return nil
}

// The kernel datapath leaves the server without passing Xray, so a VPN would be ignored.
func checkVPNDatapath(in *model.Inbound) error {
	var cfg amneziawg.InboundSettings
	if in.VPNProfile != "" && (json.Unmarshal([]byte(in.Settings), &cfg) != nil || cfg.Server == nil || cfg.Server.KernelMode) {
		return errors.New("VPN routing needs AmneziaWG userspace mode")
	}
	return nil
}

// Validate against a synthetic listener. Preview must not allocate a relay.
func validateVPNTemplate(raw string) error {
	var cfg xray.Config
	if err := json.Unmarshal([]byte(raw), &cfg); err != nil {
		return err
	}
	return injectXrayVPN(&cfg, []*model.Inbound{{Tag: "inbound-preview", Enable: true, VPNProfile: "preview"}}, nil)
}

var errVPNLua = errors.New("Xray VPN profiles require rule-based routing, disable the routing script first")

func checkInboundVPNUse(m *coremgr.Manager, action string, next coremgr.Instance) error {
	var old coremgr.Instance
	for _, state := range m.Snapshot().Instances {
		if state.Name == next.Name {
			old = state.Instance
			break
		}
	}
	if provider, _ := coremgr.ProviderOf(old); provider == "" {
		return nil
	}
	var profiles []string
	if err := database.GetDB().Model(&model.Inbound{}).Where("vpn_profile <> ''").Distinct().Pluck("vpn_profile", &profiles).Error; err != nil {
		return err
	}
	for _, raw := range profiles {
		if coremgr.VPNRouteUses(raw, old) && (action == "delete" || !coremgr.VPNRouteUses(raw, next)) {
			return errors.New("change the dependent inbound VPN selection first")
		}
	}
	return nil
}

// An unavailable or stale choice is a deny route. Only compatible IP tunnels may also carry UDP.
func inboundVPNPort(raw string) int {
	if m, err := Cores(); err == nil {
		if port, _, err := m.VPNRoute(raw); err == nil {
			return port
		}
	}
	return 0
}

// previewVPNPort stands in for a relay in a configuration that is only checked.
func previewVPNPort(raw string) int {
	if m, err := Cores(); err != nil || m.ValidateVPNRoute(raw) != nil {
		return 0
	}
	return 1
}

// retireVPNPorts closes the relays that neither core refers to after a change.
func retireVPNPorts(m *coremgr.Manager) {
	var running string
	if core := currentCore(); core != nil && core.IsRunning() && core.GetConfig() != nil {
		running = string(core.GetConfig().OutboundConfigs)
	}
	m.RetireVPNRoutes(running)
}

func injectSingVPN(cfg map[string]any, tag string, port int, udp bool) error {
	route, _ := cfg["route"].(map[string]any)
	if route == nil {
		if cfg["route"] != nil {
			return errors.New("invalid sing-box route")
		}
		route = map[string]any{}
		cfg["route"] = route
	}
	rules, ok := route["rules"].([]any)
	if !ok && route["rules"] != nil {
		return errors.New("invalid sing-box rules")
	}
	var added []any
	if port > 0 {
		const out = "~panel-vpn"
		list, valid := cfg["outbounds"].([]any)
		if !valid && cfg["outbounds"] != nil {
			return errors.New("invalid sing-box outbounds")
		}
		// With no explicit outbounds sing-box defaults to direct. Never make
		// the selected listener's proxy the default for other services.
		if len(list) == 0 {
			list = []any{map[string]any{"type": "direct", "tag": "~panel-vpn-default"}}
		}
		proxy := map[string]any{"type": "socks", "tag": out, "server": "127.0.0.1", "server_port": port, "version": "5"}
		rule := map[string]any{"inbound": tag, "action": "route", "outbound": out}
		if !udp {
			proxy["network"] = "tcp"
			rule["network"] = "tcp"
		}
		cfg["outbounds"] = append(list, proxy)
		added = append(added, rule)
	}
	added = append(added, map[string]any{"inbound": tag, "action": "reject"})
	// Keep initial deny rules ahead of our catch-all, including DNS policy blocks.
	at := 0
	for _, v := range rules {
		r, _ := v.(map[string]any)
		if r["action"] != "reject" {
			break
		}
		at++
	}
	route["rules"] = slices.Insert(rules, at, added...)
	return nil
}

func injectXrayVPN(cfg *xray.Config, inbounds []*model.Inbound, resolve func(string) int) error {
	var selected []*model.Inbound
	for _, in := range inbounds {
		if in.Enable && in.VPNProfile != "" && (!in.OutsideXray() || in.Protocol == model.AmneziaWG) {
			if in.Tag == "" || in.Tag == "api" || in.Tag == panelEgressTag || in.Tag == dnsOwnTag {
				return errors.New("VPN routing requires an inbound tag")
			}
			selected = append(selected, in)
		}
	}
	if len(selected) == 0 {
		return nil
	}
	var outbounds []json.RawMessage
	if json.Unmarshal(cfg.OutboundConfigs, &outbounds) != nil || len(outbounds) == 0 {
		return errors.New("VPN routing needs a default Xray outbound")
	}
	routing := map[string]any{}
	if len(cfg.RouterConfig) > 0 {
		d := json.NewDecoder(bytes.NewReader(cfg.RouterConfig))
		d.UseNumber()
		if err := d.Decode(&routing); err != nil {
			return err
		}
		if routing == nil {
			routing = map[string]any{}
		}
	}
	var onDemand bool
	for k, v := range routing {
		if strings.EqualFold(k, "domainStrategy") {
			name, _ := v.(string)
			onDemand = onDemand || strings.EqualFold(name, "IPOnDemand")
		}
		if strings.EqualFold(k, "script") && v != "" {
			return errVPNLua
		}
		if strings.EqualFold(k, "rules") && k != "rules" {
			return errors.New("use a single lowercase Xray rules field for VPN routing")
		}
	}
	rules, ok := routing["rules"].([]any)
	if !ok && routing["rules"] != nil {
		return errors.New("invalid Xray routing rules")
	}
	// An unrelated balancer must not pick a managed relay by tag prefix.
	balancers, _ := routing["balancers"].([]any)
	for _, b := range balancers {
		group, _ := b.(map[string]any)
		selectors, _ := group["selector"].([]any)
		for _, v := range selectors {
			if prefix, ok := v.(string); ok && (strings.HasPrefix("~panel-vpn-", prefix) || strings.HasPrefix(prefix, "~panel-vpn-")) {
				return errors.New("balancer selector overlaps reserved Xray VPN tags")
			}
		}
	}
	deny := map[string]bool{}
	for _, raw := range outbounds {
		var ob struct{ Tag, Protocol string }
		if err := json.Unmarshal(raw, &ob); err != nil {
			return err
		}
		if strings.HasPrefix(ob.Tag, "~panel-vpn-") {
			return errors.New("reserved Xray VPN outbound tag")
		}
		if ob.Protocol == "blackhole" && ob.Tag != "" {
			deny[ob.Tag] = true
		}
	}
	at := 0
	var earlyDNS bool
	for _, v := range rules {
		rule, _ := v.(map[string]any)
		out, _ := rule["outboundTag"].(string)
		from, _ := rule["inboundTag"].([]any)
		if !deny[out] && !(len(from) == 1 && (from[0] == "api" || from[0] == panelEgressTag || from[0] == dnsOwnTag)) {
			break
		}
		if onDemand {
			for k := range rule {
				if strings.EqualFold(k, "ip") {
					earlyDNS = true
				}
			}
		}
		at++
	}
	if resolve == nil {
		if earlyDNS {
			return errors.New("Xray IPOnDemand may resolve VPN destinations outside the tunnel before IP restrictions; use AsIs or IPIfNonMatch")
		}
		return nil
	}
	const blocked = "~panel-vpn-deny"
	outbounds = append(outbounds, json.RawMessage(`{"tag":"~panel-vpn-deny","protocol":"blackhole","settings":{}}`))
	var added []any
	var tags []string
	for _, in := range selected {
		tags = append(tags, in.Tag)
		if port := resolve(in.VPNProfile); port > 0 {
			target := fmt.Sprintf("~panel-vpn-%d", in.Id)
			outbounds = append(outbounds, json.RawMessage(fmt.Sprintf(`{"tag":%q,"protocol":"socks","settings":{"address":"127.0.0.1","port":%d}}`, target, port)))
			network := "tcp"
			if coremgr.VPNRouteUDP(in.VPNProfile) {
				network = "tcp,udp"
			}
			added = append(added, map[string]any{"type": "field", "network": network, "inboundTag": []string{in.Tag}, "outboundTag": target})
		}
	}
	added = append(added, map[string]any{"type": "field", "inboundTag": tags, "outboundTag": blocked})
	rules = slices.Insert(rules, at, added...)
	if earlyDNS {
		// Legacy templates may still use IPOnDemand. Never skip their IP
		// restrictions or resolve payload domains through Xray's resolver.
		rules = slices.Insert(rules, 0, any(map[string]any{"type": "field", "inboundTag": tags, "domain": []string{"regexp:.+"}, "outboundTag": blocked}))
	}
	routing["rules"] = rules
	var err error
	if cfg.RouterConfig, err = json.Marshal(routing); err != nil {
		return err
	}
	cfg.OutboundConfigs, err = json.Marshal(outbounds)
	return err
}
