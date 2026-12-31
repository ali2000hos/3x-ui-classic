package service

import (
	"crypto/sha256"
	_ "embed"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/mhsanaei/3x-ui/v2/config"
	"github.com/mhsanaei/3x-ui/v2/database"
	"github.com/mhsanaei/3x-ui/v2/database/model"
	"github.com/mhsanaei/3x-ui/v2/util/common"
	"github.com/mhsanaei/3x-ui/v2/util/xraycompat"
	"github.com/mhsanaei/3x-ui/v2/xray"
)

// XraySettingService provides business logic for Xray configuration management.
// It handles validation and storage of Xray template configurations.
type XraySettingService struct {
	SettingService
}

// XrayTemplateRevision names the state of the template a page was given. The keys a WARP
// rotation replaces are left out: keepRotatedWarp merges those into a page opened before it.
func XrayTemplateRevision(template string) string {
	var value map[string]any
	if json.Unmarshal([]byte(template), &value) == nil {
		settings := warpSettings(value)
		for _, key := range rotatedWarpKeys {
			delete(settings, key)
		}
		if canonical, err := json.Marshal(value); err == nil {
			template = string(canonical)
		}
	}
	return fmt.Sprintf("%x", sha256.Sum256([]byte(template)))
}

// SaveXraySetting stores the template. A revision, when given, must still be the stored one's.
func (s *XraySettingService) SaveXraySetting(newXraySettings, revision string) error {
	// The frontend round-trips the whole getXraySetting response back
	// through the textarea, so if it has ever received a wrapped
	// payload (see UnwrapXrayTemplateConfig) it sends that same wrapper
	// back here. Strip it before validation/storage, otherwise we save
	// garbage the next read can't recover from without this same call.
	newXraySettings = UnwrapXrayTemplateConfig(newXraySettings)
	if data, err := s.SettingService.GetWarp(); err == nil && data != "" {
		var account map[string]string
		if stored, err := s.SettingService.GetXrayConfigTemplate(); err == nil && json.Unmarshal([]byte(data), &account) == nil {
			newXraySettings = keepRotatedWarp(newXraySettings, UnwrapXrayTemplateConfig(stored), account["old_private_key"])
		}
	}
	if err := s.CheckXrayConfig(newXraySettings); err != nil {
		return err
	}
	if hoisted, err := EnsureStatsRouting(newXraySettings); err == nil {
		newXraySettings = hoisted
	}
	// Serialize a draft save with listener changes, including changes by
	// another administrator. Leave pre-existing, unmanaged templates alone.
	coreLifecycle.Lock()
	defer coreLifecycle.Unlock()
	if r := activeCores.Load(); r != nil {
		st := r.connection.Snapshot()
		if st.LastSwitch != 0 || st.Config.Enabled {
			if err := checkConnectionOutbound(newXraySettings, st.Config); err != nil {
				return err
			}
		}
	}
	inboundWrites.Lock()
	defer inboundWrites.Unlock()
	if revision != "" {
		stored, err := s.SettingService.GetXrayConfigTemplate()
		if err != nil {
			return err
		}
		if revision != XrayTemplateRevision(UnwrapXrayTemplateConfig(stored)) {
			return common.NewError("These settings changed while the page was open. Copy what you need, then reload the page.")
		}
	}
	if err := validateVPNTemplate(newXraySettings); err != nil {
		var n int64
		if e := database.GetDB().Model(&model.Inbound{}).Where("vpn_profile <> '' AND protocol <> ?", model.SingBox).Count(&n).Error; e != nil {
			return e
		}
		if n > 0 {
			return err
		}
	}
	return s.SettingService.saveSetting("xrayTemplateConfig", newXraySettings)
}

func (s *XraySettingService) CheckXrayConfig(XrayTemplateConfig string) error {
	stored, err := s.GetXrayConfigTemplate()
	if err != nil {
		return err
	}
	if err := validateResolvers(XrayTemplateConfig, stored); err != nil {
		return err
	}
	xrayConfig := &xray.Config{}
	err = json.Unmarshal([]byte(XrayTemplateConfig), xrayConfig)
	if err != nil {
		return common.NewError("xray template config invalid:", err)
	}
	if strings.Contains(XrayTemplateConfig, `"`+exitPrefix) {
		return common.NewError("names that start with", exitPrefix, "belong to the panel")
	}
	if err := checkExitEntries(XrayTemplateConfig); err != nil {
		return err
	}
	if err := checkObservatories(xrayConfig); err != nil {
		return err
	}
	if err := checkServerGeo(xrayConfig.RouterConfig); err != nil {
		return err
	}
	if routing, found, err := localLua(xrayConfig.RouterConfig, true); err != nil {
		return err
	} else if found {
		// one that is stored like that must stay editable
		if scriptWithExits(XrayTemplateConfig) && !scriptWithExits(UnwrapXrayTemplateConfig(stored)) {
			return errExitScript
		}
		inbounds, err := (&InboundService{}).GetAllInbounds()
		if err != nil {
			return err
		}
		if !(&XrayService{}).exitUse(inbounds).empty() {
			return errExitScript
		}
		if err := xray.TestConfig(xray.GetBinaryPath(), fmt.Appendf(nil, `{"routing":%s}`, routing)); err != nil {
			return err
		}
	}
	if err := testDNSScript(xray.GetBinaryPath(), xrayConfig.DNSConfig); err != nil {
		return err
	}
	if err := testOutbounds(xray.GetBinaryPath(), xrayConfig.OutboundConfigs); err != nil {
		return err
	}
	// a file that is not there yet is left out when the config is built, so check the same
	return testGeodata(xray.GetBinaryPath(), dropMissingGeoAssets(xrayConfig.Geodata, config.GetBinFolderPath()))
}

// scriptWithExits tells whether a script replaces the rules that subscriptions and groups need.
func scriptWithExits(template string) bool {
	var source exitSource
	var config xray.Config
	return json.Unmarshal([]byte(template), &source) == nil && len(source.subs()) > 0 &&
		json.Unmarshal([]byte(template), &config) == nil && usesRoutingScript(config.RouterConfig)
}

// testGeodata refuses a geodata section the core would not start with.
func testGeodata(binary string, geodata []byte) error {
	if len(geodata) == 0 {
		return nil
	}
	if err := xray.TestConfig(binary, fmt.Appendf(nil, `{"geodata":%s}`, geodata)); err != nil {
		return common.NewError("xray refuses the geodata settings:", err)
	}
	return nil
}

// testDNSScript has the core load a DNS script before it is saved: a missing file or
// a setting that does not go with a script would keep it from starting.
func testDNSScript(binary string, dnsConfig []byte) error {
	confined, found, err := localLua(dnsConfig, false)
	if err != nil {
		return err
	}
	if !found {
		return nil
	}
	if err := xray.TestConfig(binary, fmt.Appendf(nil, `{"dns":%s}`, confined)); err != nil {
		return common.NewError("xray refuses the DNS script:", err)
	}
	return nil
}

// checkObservatories refuses a duration the core cannot read, which would keep it from starting.
func checkObservatories(config *xray.Config) error {
	var plain struct{ ProbeInterval string }
	var burst struct {
		PingConfig struct{ Interval, Timeout string }
	}
	for _, section := range []struct {
		raw  []byte
		into any
	}{{config.Observatory, &plain}, {config.BurstObservatory, &burst}} {
		if len(section.raw) == 0 {
			continue
		}
		if err := json.Unmarshal(section.raw, section.into); err != nil {
			return common.NewError("observatory settings invalid:", err)
		}
	}
	for _, value := range []string{plain.ProbeInterval, burst.PingConfig.Interval, burst.PingConfig.Timeout} {
		if _, err := time.ParseDuration(value); value != "" && err != nil {
			return common.NewError("observatory settings invalid:", err)
		}
	}
	return nil
}

// testOutbounds asks the core itself whether it loads the outbounds, so that one
// bad outbound is refused at save time instead of keeping the core from starting.
func testOutbounds(binary string, outbounds []byte) error {
	if len(outbounds) == 0 {
		return nil
	}
	converted, err := (&awgPlan{}).transform(outbounds)
	if err != nil {
		return err
	}
	managed, err := panelOpenVPN.TransformRedacted(json.RawMessage(converted))
	if err != nil {
		return err
	}
	err = xray.TestConfig(binary, fmt.Appendf(nil, `{"outbounds":%s}`, xraycompat.Outbounds(managed)))
	if err != nil {
		return common.NewError("xray refuses the outbounds:", err)
	}
	return nil
}

// UnwrapXrayTemplateConfig returns the raw xray config JSON from `raw`,
// peeling off any number of `{ "inboundTags": ..., "outboundTestUrl": ...,
// "xraySetting": <real config> }` response-shaped wrappers that may have
// ended up in the database.
//
// How it got there: getXraySetting used to embed the raw DB value as
// `xraySetting` in its response without checking whether the stored
// value was already that exact response shape. If the frontend then
// saved it verbatim (the textarea is a round-trip of the JSON it was
// handed), the wrapper got persisted — and each subsequent save nested
// another layer, producing the blank Xray Settings page reported in
// issue #4059.
//
// If `raw` does not look like a wrapper, it is returned unchanged.
func UnwrapXrayTemplateConfig(raw string) string {
	const maxDepth = 8 // defensive cap against pathological multi-nest values
	for i := 0; i < maxDepth; i++ {
		var top map[string]json.RawMessage
		if err := json.Unmarshal([]byte(raw), &top); err != nil {
			return raw
		}
		inner, ok := top["xraySetting"]
		if !ok {
			return raw
		}
		// Real xray configs never contain a top-level "xraySetting" key,
		// but they do contain things like "inbounds"/"outbounds"/"api".
		// If any of those are present, we're already at the real config
		// and the "xraySetting" field is either user data or coincidence
		// — don't touch it.
		for _, k := range []string{"inbounds", "outbounds", "routing", "api", "dns", "log", "policy", "stats"} {
			if _, hit := top[k]; hit {
				return raw
			}
		}
		// Peel off one layer.
		unwrapped := string(inner)
		// `xraySetting` may be stored either as a JSON object or as a
		// JSON-encoded string of an object. Handle both.
		var asStr string
		if err := json.Unmarshal(inner, &asStr); err == nil {
			unwrapped = asStr
		}
		raw = unwrapped
	}
	return raw
}

// EnsureStatsRouting hoists the `api -> api` routing rule to the front
// of routing.rules so the stats query path is never starved by a
// catch-all rule the admin may have added or reordered above it.
//
// Why this matters (#4113, #2818): an admin who adds a cascade outbound
// (e.g. vless to another server) and a routing rule sending all inbound
// traffic to it ends up sending the internal stats inbound's traffic to
// that cascade too, since rules are evaluated top-to-bottom and the
// catch-all matches first. The panel's gRPC stats query then can't reach
// the running xray instance, GetTraffic returns nothing, and every
// client appears offline with zero traffic even though the actual proxy
// path works fine.
//
// The api inbound is special-cased internal infrastructure for the
// panel, not something the admin should ever route to a real outbound.
// Keeping its rule pinned at index 0 is the only correct configuration.
//
// If the api rule is already at index 0 the input is returned unchanged.
// If it exists somewhere else it is moved. If it is missing entirely a
// default rule (`type=field, inboundTag=[api], outboundTag=api`) is
// inserted at the front. Other routing entries keep their relative order.
func EnsureStatsRouting(raw string) (string, error) {
	var cfg map[string]json.RawMessage
	if err := json.Unmarshal([]byte(raw), &cfg); err != nil {
		return raw, err
	}

	var routing map[string]json.RawMessage
	if r, ok := cfg["routing"]; ok && len(r) > 0 {
		if err := json.Unmarshal(r, &routing); err != nil {
			return raw, err
		}
	}
	if routing == nil {
		routing = make(map[string]json.RawMessage)
	}

	var rules []map[string]any
	if r, ok := routing["rules"]; ok && len(r) > 0 {
		if err := json.Unmarshal(r, &rules); err != nil {
			return raw, err
		}
	}

	apiIdx := findApiRule(rules)
	if apiIdx == 0 {
		return raw, nil // already correct, don't churn the JSON
	}

	var apiRule map[string]any
	if apiIdx > 0 {
		apiRule = rules[apiIdx]
		rules = append(rules[:apiIdx], rules[apiIdx+1:]...)
	} else {
		apiRule = map[string]any{
			"type":        "field",
			"inboundTag":  []string{"api"},
			"outboundTag": "api",
		}
	}
	rules = append([]map[string]any{apiRule}, rules...)

	rulesJSON, err := json.Marshal(rules)
	if err != nil {
		return raw, err
	}
	routing["rules"] = rulesJSON

	routingJSON, err := json.Marshal(routing)
	if err != nil {
		return raw, err
	}
	cfg["routing"] = routingJSON

	out, err := json.Marshal(cfg)
	if err != nil {
		return raw, err
	}
	return string(out), nil
}

// findApiRule returns the index of the routing rule that targets the
// internal api inbound (inboundTag contains "api" and outboundTag is
// "api"), or -1 if no such rule exists.
func findApiRule(rules []map[string]any) int {
	for i, rule := range rules {
		if outTag, _ := rule["outboundTag"].(string); outTag != "api" {
			continue
		}
		raw, ok := rule["inboundTag"]
		if !ok {
			continue
		}
		// inboundTag is usually []string but can come as []any from a
		// roundtrip through map[string]any. Accept both shapes.
		switch tags := raw.(type) {
		case []any:
			for _, t := range tags {
				if s, ok := t.(string); ok && s == "api" {
					return i
				}
			}
		case []string:
			for _, s := range tags {
				if s == "api" {
					return i
				}
			}
		case string:
			if tags == "api" {
				return i
			}
		}
	}
	return -1
}
