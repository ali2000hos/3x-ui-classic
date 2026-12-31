package xray

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/mhsanaei/3x-ui/v2/config"
	"github.com/mhsanaei/3x-ui/v2/util/xraycompat"

	"github.com/xtls/xray-core/app/proxyman/command"
	"github.com/xtls/xray-core/app/router"
	routerService "github.com/xtls/xray-core/app/router/command"
	"github.com/xtls/xray-core/common/serial"
	"github.com/xtls/xray-core/infra/conf"
)

// LiveChange is what the running core can take over without a restart: outbounds,
// and routing rules with their balancers. Inbounds are left as they run.
type LiveChange struct {
	Remove  []string          // outbound tags
	Add     []json.RawMessage // outbounds, changed ones included
	Routing json.RawMessage   // the new routing section, nil when unchanged
}

func (c *LiveChange) Empty() bool {
	return len(c.Remove) == 0 && len(c.Add) == 0 && c.Routing == nil
}

// PlanLiveChange compares the running config with the wanted one. An error says why
// only a restart can get there.
func PlanLiveChange(running, wanted *Config) (*LiveChange, error) {
	if err := sameOutsideLiveParts(running, wanted); err != nil {
		return nil, err
	}
	change := &LiveChange{}
	oldOut, err := taggedOutbounds(running.OutboundConfigs)
	if err != nil {
		return nil, err
	}
	newOut, err := taggedOutbounds(wanted.OutboundConfigs)
	if err != nil {
		return nil, err
	}
	// the core takes the first outbound as the default one
	if len(oldOut) == 0 || len(newOut) == 0 || oldOut[0].tag != newOut[0].tag || oldOut[0].json != newOut[0].json {
		return nil, errors.New("the first (default) outbound changed")
	}
	find := func(list []outbound, tag string) *outbound {
		if i := slices.IndexFunc(list, func(o outbound) bool { return o.tag == tag }); i >= 0 {
			return &list[i]
		}
		return nil
	}
	for _, old := range oldOut {
		if now := find(newOut, old.tag); now == nil || now.json != old.json {
			if !old.replaceable() || (now != nil && !now.replaceable()) {
				return nil, fmt.Errorf("outbound %q is a reverse or WireGuard outbound", old.tag)
			}
			change.Remove = append(change.Remove, old.tag)
		}
	}
	for _, now := range newOut {
		if old := find(oldOut, now.tag); old == nil || old.json != now.json {
			if !now.replaceable() {
				return nil, fmt.Errorf("outbound %q is a reverse or WireGuard outbound", now.tag)
			}
			change.Add = append(change.Add, json.RawMessage(now.json))
		}
	}

	oldRouting, err := canonical(running.RouterConfig)
	if err != nil {
		return nil, err
	}
	newRouting, err := canonical(wanted.RouterConfig)
	if err != nil {
		return nil, err
	}
	if oldRouting != newRouting {
		if fixedRouting(running.RouterConfig) != fixedRouting(wanted.RouterConfig) {
			return nil, errors.New("a routing option other than rules and balancers changed")
		}
		if !strings.Contains(string(running.API), `"RoutingService"`) {
			return nil, errors.New(`routing needs "RoutingService" in api.services of the Xray config`)
		}
		change.Routing = json.RawMessage(wanted.RouterConfig)
	}
	return change, nil
}

// canonical is the JSON with sorted keys and no layout, so reformatting is not a change.
func canonical(raw []byte) (string, error) {
	if len(raw) == 0 {
		return "null", nil
	}
	var value any
	if err := json.Unmarshal(raw, &value); err != nil {
		return "", err
	}
	out, err := json.Marshal(value)
	return string(out), err
}

func sameOutsideLiveParts(running, wanted *Config) error {
	strip := func(c *Config) (map[string]string, error) {
		rest := *c
		rest.InboundConfigs, rest.OutboundConfigs, rest.RouterConfig = nil, nil, nil
		data, err := json.Marshal(&rest)
		if err != nil {
			return nil, err
		}
		var sections map[string]json.RawMessage
		if err := json.Unmarshal(data, &sections); err != nil {
			return nil, err
		}
		out := map[string]string{}
		for name, raw := range sections {
			if out[name], err = canonical(raw); err != nil {
				return nil, err
			}
		}
		return out, nil
	}
	old, err := strip(running)
	if err != nil {
		return err
	}
	now, err := strip(wanted)
	if err != nil {
		return err
	}
	for name, value := range now {
		if old[name] != value {
			return fmt.Errorf("the %q section changed", name)
		}
	}
	// geodata is omitted when unset, so a removed section only shows up in old
	for name := range old {
		if _, ok := now[name]; !ok {
			return fmt.Errorf("the %q section was removed", name)
		}
	}
	return nil
}

type outbound struct {
	tag, json string
}

func (o outbound) replaceable() bool {
	var fields map[string]any
	_ = json.Unmarshal([]byte(o.json), &fields)
	return fields["protocol"] != "wireguard" && !hasKey(fields, "reverse")
}

func taggedOutbounds(raw []byte) ([]outbound, error) {
	var list []json.RawMessage
	if len(raw) > 0 {
		if err := json.Unmarshal(raw, &list); err != nil {
			return nil, err
		}
	}
	seen := map[string]bool{}
	out := make([]outbound, 0, len(list))
	for _, item := range list {
		var head struct{ Tag string }
		text, err := canonical(item)
		if err != nil {
			return nil, err
		}
		if err := json.Unmarshal(item, &head); err != nil {
			return nil, err
		}
		if head.Tag == "" || seen[head.Tag] {
			return nil, errors.New("every outbound needs its own tag")
		}
		seen[head.Tag] = true
		out = append(out, outbound{head.Tag, text})
	}
	return out, nil
}

// fixedRouting is the part of the routing section the core reads at start only.
func fixedRouting(raw []byte) string {
	var section map[string]any
	_ = json.Unmarshal(raw, &section)
	delete(section, "rules")
	delete(section, "balancers")
	out, _ := json.Marshal(section)
	return string(out)
}

func hasKey(value any, key string) bool {
	switch v := value.(type) {
	case map[string]any:
		for k, item := range v {
			if (k == key && item != nil) || hasKey(item, key) {
				return true
			}
		}
	case []any:
		return slices.ContainsFunc(v, func(item any) bool { return hasKey(item, key) })
	}
	return false
}

// useGeoFolder: geoip:/geosite: rules, also those of an outbound, are read from the folder
// the core uses.
func useGeoFolder() {
	if os.Getenv("XRAY_LOCATION_ASSET") == "" {
		os.Setenv("XRAY_LOCATION_ASSET", config.GetBinFolderPath())
	}
}

func buildRouting(raw []byte) (*router.Config, error) {
	useGeoFolder()
	var routing conf.RouterConfig
	if err := json.Unmarshal(raw, &routing); err != nil {
		return nil, err
	}
	return routing.Build()
}

// CheckRouting tells whether the core could load a routing section, Geo files included.
func CheckRouting(raw []byte) error {
	built, err := buildRouting(raw)
	if err != nil {
		return err
	}
	for _, rule := range built.Rule {
		if _, err := rule.BuildCondition(); err != nil { // compiles the patterns
			return err
		}
	}
	return nil
}

// CheckOutbound tells whether the core could load an outbound. The outbound may come from
// another server: the core's own code can panic on it, which must not end the panel.
func CheckOutbound(raw []byte) (err error) {
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("the core cannot read it: %v", r)
		}
	}()
	useGeoFolder()
	var list []conf.OutboundDetourConfig
	if err := json.Unmarshal(xraycompat.Outbounds([]byte("["+string(raw)+"]")), &list); err != nil {
		return err
	}
	_, err = list[0].Build()
	return err
}

// OverrideBalancer makes a balancer of the running core pick one outbound. The core
// forgets it with the next rule change.
func (x *XrayAPI) OverrideBalancer(balancer, target string) error {
	if x.grpcClient == nil {
		return errNotConnected
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_, err := routerService.NewRoutingServiceClient(x.grpcClient).OverrideBalancerTarget(ctx,
		&routerService.OverrideBalancerTargetRequest{BalancerTag: balancer, Target: target})
	return err
}

// PrepareLive builds everything the change needs and returns the call that sends it.
// An error from PrepareLive leaves the core untouched; after an error from send the
// core may be half changed and needs a restart.
func (x *XrayAPI) PrepareLive(change *LiveChange) (send func() error, err error) {
	if x.HandlerServiceClient == nil {
		return nil, errNotConnected
	}
	useGeoFolder()
	var outbounds []*command.AddOutboundRequest
	for _, raw := range change.Add {
		var list []conf.OutboundDetourConfig
		if err := json.Unmarshal(xraycompat.Outbounds([]byte("["+string(raw)+"]")), &list); err != nil {
			return nil, err
		}
		built, err := list[0].Build()
		if err != nil {
			return nil, err
		}
		outbounds = append(outbounds, &command.AddOutboundRequest{Outbound: built})
	}
	var rules *routerService.AddRuleRequest
	if change.Routing != nil {
		built, err := buildRouting(change.Routing)
		if err != nil {
			return nil, err
		}
		rules = &routerService.AddRuleRequest{Config: serial.ToTypedMessage(built)}
	}

	return func() error {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		handlers := *x.HandlerServiceClient
		for _, tag := range change.Remove {
			if _, err := handlers.RemoveOutbound(ctx, &command.RemoveOutboundRequest{Tag: tag}); err != nil {
				return err
			}
		}
		for _, request := range outbounds {
			if _, err := handlers.AddOutbound(ctx, request); err != nil {
				return err
			}
		}
		if rules != nil {
			if _, err := routerService.NewRoutingServiceClient(x.grpcClient).AddRule(ctx, rules); err != nil {
				return err
			}
		}
		return nil
	}, nil
}
