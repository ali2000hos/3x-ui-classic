package service

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/mhsanaei/3x-ui/v2/internal/amneziawgkern"
	"github.com/mhsanaei/3x-ui/v2/internal/amneziawgnet"
	"maps"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"

	"github.com/mhsanaei/3x-ui/v2/config"
	"github.com/mhsanaei/3x-ui/v2/database/model"
	"github.com/mhsanaei/3x-ui/v2/logger"
	"github.com/mhsanaei/3x-ui/v2/util/destination"
	"github.com/mhsanaei/3x-ui/v2/util/json_util"
	"github.com/mhsanaei/3x-ui/v2/util/xraycompat"
	"github.com/mhsanaei/3x-ui/v2/xray"

	"go.uber.org/atomic"
)

var (
	p                 *xray.Process
	lock              sync.Mutex
	isNeedXrayRestart atomic.Bool // Indicates that restart was requested for Xray
	isManuallyStopped atomic.Bool // Indicates that Xray was stopped manually from the panel
	processMu         sync.RWMutex
	refused           atomic.String // why the running core was not replaced
)

// XrayService provides business logic for Xray process management.
// It handles starting, stopping, restarting Xray, and managing its configuration.
type XrayService struct {
	inboundService InboundService
	settingService SettingService
	xrayAPI        xray.XrayAPI
}

func currentCore() *xray.Process {
	processMu.RLock()
	defer processMu.RUnlock()
	return p
}
func publishCore(next *xray.Process) {
	if next != nil {
		noteRules(next.GetConfig())
	} else {
		noteRules(nil)
	}
	processMu.Lock()
	p = next
	processMu.Unlock()
}

// IsXrayRunning checks if the Xray process is currently running.
func (s *XrayService) IsXrayRunning() bool {
	p := currentCore()
	return p != nil && p.IsRunning()
}

// RefusedConfig is why the saved configuration is not the one running, or "".
func (s *XrayService) RefusedConfig() string {
	return refused.Load()
}

// GetXrayErr returns the error from the Xray process, if any.
func (s *XrayService) GetXrayErr() error {
	p := currentCore()
	if p == nil {
		return nil
	}

	err := p.GetErr()
	if err == nil {
		return nil
	}

	if runtime.GOOS == "windows" && err.Error() == "exit status 1" {
		// exit status 1 on Windows means that Xray process was killed
		// as we kill process to stop in on Windows, this is not an error
		return nil
	}

	return err
}

// GetXrayResult returns the result string from the Xray process.
func (s *XrayService) GetXrayResult() string {

	if s.IsXrayRunning() {
		return ""
	}
	p := currentCore()
	if p == nil {
		return ""
	}

	result := p.GetResult()

	if runtime.GOOS == "windows" && result == "exit status 1" {
		// exit status 1 on Windows means that Xray process was killed
		// as we kill process to stop in on Windows, this is not an error
		return ""
	}

	return result
}

// GetXrayVersion returns the version of the running Xray process.
func (s *XrayService) GetXrayVersion() string {
	p := currentCore()
	if p == nil {
		return "Unknown"
	}
	return p.GetVersion()
}

// RemoveIndex removes an element at the specified index from a slice.
// Returns a new slice with the element removed.
func RemoveIndex(s []any, index int) []any {
	return append(s[:index], s[index+1:]...)
}

// setShadowsocksClientMethods repairs client methods: the panel drops them when it
// rewrites clients, and one missing method stops the whole core from starting.
// Legacy ciphers need the inbound's method on every client, 2022 ciphers need none.
func setShadowsocksClientMethods(settings map[string]any, clients []any) {
	method, _ := settings["method"].(string)
	for _, client := range clients {
		c, ok := client.(map[string]any)
		if !ok {
			continue
		}
		if strings.HasPrefix(method, "2022-") {
			delete(c, "method")
		} else if method != "" {
			c["method"] = method
		}
	}
}

// dropLegacyReverse leaves the 2.9 "reverse" object out of the generated config,
// because the core refuses even an empty one and does not start. Storage keeps it for
// the tunnel conversion. Rules that point at a portal tag stay: the core drops their
// traffic instead of sending it out directly.
func dropLegacyReverse(config *xray.Config) {
	if len(config.Reverse) == 0 || string(config.Reverse) == "null" {
		return
	}
	var reverse struct {
		Portals []struct{ Tag string } `json:"portals"`
	}
	if err := json.Unmarshal(config.Reverse, &reverse); err == nil {
		var portals []string
		for _, portal := range reverse.Portals {
			portals = append(portals, portal.Tag)
		}
		closeDeadBalancers(config, portals)
	}
	config.Reverse = nil
	logger.Warning("the old reverse tunnel is off: the Xray core no longer supports it")
}

// closeDeadBalancers covers balancers that could only pick a portal. With nothing to
// pick, the core sends the traffic to the default outbound, so their rules are pointed
// at the portal tag itself, which the core drops.
func closeDeadBalancers(config *xray.Config, portals []string) {
	var routing map[string]any
	var outbounds []struct{ Tag string }
	if json.Unmarshal(config.RouterConfig, &routing) != nil || json.Unmarshal(config.OutboundConfigs, &outbounds) != nil {
		return
	}
	// selectors match tags by prefix
	matches := func(tag string, selectors []any) bool {
		return slices.ContainsFunc(selectors, func(v any) bool {
			prefix, ok := v.(string)
			return ok && prefix != "" && strings.HasPrefix(tag, prefix)
		})
	}
	dead := map[any]string{}
	balancers, _ := routing["balancers"].([]any)
	for _, b := range balancers {
		balancer, _ := b.(map[string]any)
		selectors, _ := balancer["selector"].([]any)
		if slices.ContainsFunc(outbounds, func(o struct{ Tag string }) bool { return matches(o.Tag, selectors) }) {
			continue
		}
		if i := slices.IndexFunc(portals, func(tag string) bool { return matches(tag, selectors) }); i >= 0 {
			dead[balancer["tag"]] = portals[i]
		}
	}
	changed := false
	rules, _ := routing["rules"].([]any)
	for _, r := range rules {
		rule, _ := r.(map[string]any)
		name, ok := rule["balancerTag"].(string)
		if portal, isDead := dead[name]; ok && isDead {
			delete(rule, "balancerTag")
			rule["outboundTag"] = portal
			changed = true
		}
	}
	if !changed {
		return
	}
	if raw, err := json.Marshal(routing); err == nil {
		config.RouterConfig = raw
	}
}

// dropRepeatedRuleTags keeps only the first routing rule under each ruleTag: the core
// does not start with two. The panel shows ruleTag as a free note, and the raw JSON
// editors let it repeat.
func dropRepeatedRuleTags(config *xray.Config) {
	var routing map[string]any
	if json.Unmarshal(config.RouterConfig, &routing) != nil {
		return
	}
	seen := map[string]bool{}
	changed := false
	rules, _ := routing["rules"].([]any)
	for _, r := range rules {
		rule, _ := r.(map[string]any)
		for key, value := range rule {
			// the core reads keys case-insensitively
			tag, ok := value.(string)
			if !ok || tag == "" || !strings.EqualFold(key, "ruleTag") {
				continue
			}
			if seen[tag] {
				delete(rule, key)
				changed = true
			}
			seen[tag] = true
		}
	}
	if !changed {
		return
	}
	if raw, err := json.Marshal(routing); err == nil {
		config.RouterConfig = raw
	}
}

// dropDisabledRules leaves out the rules switched off in the panel. The core has no such
// flag and would apply them.
func dropDisabledRules(config *xray.Config) {
	var routing map[string]json.RawMessage
	var rules []json.RawMessage
	if json.Unmarshal(config.RouterConfig, &routing) != nil || json.Unmarshal(routing["rules"], &rules) != nil {
		return
	}
	enabled := slices.DeleteFunc(slices.Clone(rules), func(raw json.RawMessage) bool {
		var rule map[string]any
		// the api rule stays: without it the panel loses the core's statistics
		return json.Unmarshal(raw, &rule) == nil && rule["enabled"] == false && rule["outboundTag"] != "api"
	})
	if len(enabled) == len(rules) {
		return
	}
	routing["rules"], _ = json.Marshal(enabled)
	if raw, err := json.Marshal(routing); err == nil {
		config.RouterConfig = raw
	}
}

// confineLogPaths keeps the core, which runs as root, from writing anywhere an admin
// types: log files always go to the log folder.
func confineLogPaths(logConfig json_util.RawMessage) json_util.RawMessage {
	var parsed map[string]any
	if json.Unmarshal(logConfig, &parsed) != nil {
		return logConfig
	}
	// the core reads keys case-insensitively, so every spelling counts
	for key, value := range parsed {
		path, ok := value.(string)
		if !ok || path == "" || path == "none" || !(strings.EqualFold(key, "access") || strings.EqualFold(key, "error")) {
			continue
		}
		base := filepath.Base(path)
		if base == "." || base == ".." || base == string(filepath.Separator) {
			base = strings.ToLower(key) + ".log"
		}
		parsed[key] = filepath.Join(config.GetLogFolder(), base)
	}
	out, err := json.Marshal(parsed)
	if err != nil {
		return logConfig
	}
	return out
}

// GetXrayConfig builds the Xray configuration for display, with secrets removed. It changes nothing.
func (s *XrayService) GetXrayConfig() (*xray.Config, error) {
	cfg, err := s.buildXrayConfig()
	if err != nil {
		return nil, err
	}
	out, err := panelOpenVPN.TransformRedacted(json.RawMessage(cfg.OutboundConfigs))
	if err != nil {
		return nil, err
	}
	cfg.OutboundConfigs = json_util.RawMessage(redactAWG(out))
	for i := range cfg.InboundConfigs {
		cfg.InboundConfigs[i].Settings = redactAWG(cfg.InboundConfigs[i].Settings)
	}
	return cfg, nil
}

func (s *XrayService) buildXrayConfig() (*xray.Config, error) {
	return s.buildAWGConfig(&awgPlan{})
}

func (s *XrayService) buildAWGConfig(awg *awgPlan) (*xray.Config, error) {
	templateConfig, err := s.settingService.GetXrayConfigTemplate()
	if err != nil {
		return nil, err
	}

	xrayConfig := &xray.Config{}
	err = json.Unmarshal([]byte(templateConfig), xrayConfig)
	if err != nil {
		return nil, err
	}

	dropDisabledRules(xrayConfig)
	dropLegacyReverse(xrayConfig)
	var source exitSource
	if err := json.Unmarshal([]byte(templateConfig), &source); err != nil {
		return nil, err
	}
	if xrayConfig.Exits, err = json.Marshal(source.Exits); err != nil {
		return nil, err
	}
	xrayConfig.LogConfig = confineLogPaths(xrayConfig.LogConfig)

	inbounds, err := s.inboundService.GetAllInbounds()
	if err != nil {
		return nil, err
	}
	// every portal, also of a disabled client or inbound: a balancer must not leak past it
	use := s.exitUse(inbounds)
	destinations := !usesRoutingScript(xrayConfig.RouterConfig)
	for _, inbound := range inbounds {
		if inbound.Enable && hasRelay(inbound) {
			if _, err := relayPort(inbound); err != nil {
				logger.Warning("inbound ", inbound.Tag, " skipped: ", err)
				continue
			}
		}
		if inbound.Enable && inbound.Protocol == model.AmneziaWG {
			cfg, d, e := awgInbound(inbound)
			if e != nil {
				return nil, e
			}
			if d != nil && d.Instance.KernelMode {
				// skipped, not fatal: every other inbound and the reverse tunnel must still start
				kernel, err := kernelDesired(d.Instance)
				if err != nil {
					logger.Warning("AmneziaWG inbound ", inbound.Tag, " skipped: ", err)
					continue
				}
				awg.kernel = append(awg.kernel, kernel)
			} else if cfg != nil && d != nil {
				xrayConfig.InboundConfigs = append(xrayConfig.InboundConfigs, *cfg)
				awg.in = append(awg.in, *d)
			}
			continue
		}
		if !inbound.Enable || inbound.OutsideXray() {
			continue
		}
		inboundConfig, err := generatedInbound(*inbound, destinations)
		if err != nil {
			return nil, err
		}
		xrayConfig.InboundConfigs = append(xrayConfig.InboundConfigs, *inboundConfig)
	}
	closeDeadBalancers(xrayConfig, use.portals)
	dropRepeatedRuleTags(xrayConfig)
	allowPrivateDNS(xrayConfig)
	xrayConfig.Geodata = dropMissingGeoAssets(xrayConfig.Geodata, config.GetBinFolderPath())
	xrayConfig.OutboundConfigs, err = awg.transform(xrayConfig.OutboundConfigs)
	if err != nil {
		return nil, err
	}
	xrayConfig.OutboundConfigs = xraycompat.Outbounds(xrayConfig.OutboundConfigs)
	panelOutbound, err := s.settingService.GetPanelOutbound()
	if err != nil {
		return nil, err
	}
	injectPanelEgress(xrayConfig, panelOutbound, egressPortFree)
	if err := applyPanelLua(xrayConfig); err != nil {
		return nil, err
	}
	if err := injectXrayVPN(xrayConfig, inbounds, inboundVPNPort); err != nil {
		return nil, err
	}
	// last, and in the same order as syncExits, or an equal config would look changed
	subs := source.subs()
	var states map[string]model.ExitState
	if len(subs) > 0 {
		if states, err = exitStates(subs); err != nil {
			return nil, err
		}
		if err := addSubExits(xrayConfig, subs, states); err != nil {
			return nil, err
		}
	}
	if destinations {
		if err := injectExits(xrayConfig, use, source.exits(use.portals)); err != nil {
			return nil, err
		}
	}
	if err := addExitProbe(xrayConfig, subs, states, exitPortFree); err != nil {
		return nil, err
	}
	xrayConfig.MoveAPIToSocket()
	xrayConfig.AddRoutingService()
	return xrayConfig, nil
}

// generatedInbound is the inbound as the core gets it: only the clients in service,
// without what the panel keeps for itself.
func generatedInbound(inbound model.Inbound, destinations bool) (*xray.InboundConfig, error) {
	// get settings clients
	settings := map[string]any{}
	json.Unmarshal([]byte(inbound.Settings), &settings)
	clients, ok := settings["clients"].([]any)
	if ok {
		// Fast O(N) lookup map for client traffic enablement
		clientStats := inbound.ClientStats
		enableMap := make(map[string]bool, len(clientStats))
		for _, clientTraffic := range clientStats {
			enableMap[clientTraffic.Email] = clientTraffic.Enable
		}

		// filter and clean clients
		final_clients := []any{} // null would be refused by the core
		for _, client := range clients {
			c, ok := client.(map[string]any)
			if !ok {
				continue
			}

			email, _ := c["email"].(string)

			// check users active or not via stats
			if enable, exists := enableMap[email]; exists && !enable {
				logger.Debugf("Remove Inbound User %s due to expiration or traffic limit", email)
				continue
			}

			// check manual disabled flag
			if manualEnable, ok := c["enable"].(bool); ok && !manualEnable {
				continue
			}

			// clear client config for additional parameters
			ticks := c["exits"]
			for key := range c {
				if inbound.Protocol == model.WireGuard {
					break // these clients become peers below
				}
				if key != "email" && key != "id" && key != "password" && key != "flow" && key != "method" && key != "auth" && key != "reverse" {
					delete(c, key)
				}
				if flow, ok := c["flow"].(string); ok && flow == "xtls-rprx-vision-udp443" {
					c["flow"] = "xtls-rprx-vision"
				}
			}
			final_clients = append(final_clients, any(c))
			if ticks != nil && destinations {
				user := maps.Clone(c)
				user["exits"] = ticks
				for _, variant := range destination.Variants(string(inbound.Protocol), user) {
					final_clients = append(final_clients, any(variant))
				}
			}
		}

		if inbound.Protocol == "shadowsocks" {
			setShadowsocksClientMethods(settings, final_clients)
			if len(clients) > 0 && len(final_clients) == 0 {
				final_clients = lockShadowsocks2022(settings)
			}
		}

		settings["clients"] = final_clients
		if inbound.Protocol == model.WireGuard {
			withWireguardPeers(settings, final_clients)
		}
		modifiedSettings, err := json.MarshalIndent(settings, "", "  ")
		if err != nil {
			return nil, err
		}

		inbound.Settings = string(modifiedSettings)
	}

	if len(inbound.StreamSettings) > 0 {
		// Unmarshal stream JSON
		var stream map[string]any
		json.Unmarshal([]byte(inbound.StreamSettings), &stream)

		// Remove the "settings" field under "tlsSettings" and "realitySettings"
		tlsSettings, ok1 := stream["tlsSettings"].(map[string]any)
		realitySettings, ok2 := stream["realitySettings"].(map[string]any)
		if ok1 || ok2 {
			if ok1 {
				delete(tlsSettings, "settings")
			} else if ok2 {
				delete(realitySettings, "settings")
			}
		}

		delete(stream, "externalProxy")
		dropRealityFinalMask(stream)

		newStream, err := json.MarshalIndent(stream, "", "  ")
		if err != nil {
			return nil, err
		}
		inbound.StreamSettings = string(xraycompat.StreamJSON(newStream))
	}

	inbound.Settings = string(xraycompat.InboundSettingsJSON(string(inbound.Protocol), []byte(inbound.Settings)))

	if inbound.Protocol == model.TUIC {
		relay, err := tuicRelay(inbound)
		if err != nil {
			return nil, err
		}
		return relay.GenXrayInboundConfig(), nil
	}
	return inbound.GenXrayInboundConfig(), nil
}

// GetXrayTraffic fetches the current traffic statistics from the running Xray process.
func (s *XrayService) GetXrayTraffic() ([]*xray.Traffic, []*xray.ClientTraffic, error) {
	traffic, clientTraffic, err := s.coreTraffic()
	// kernel interfaces pass traffic, and are billed, whatever the state of the core
	kt, kc := collectKernelAWG()
	if err != nil && len(kt) == 0 {
		return nil, nil, err
	}
	return append(traffic, kt...), append(clientTraffic, kc...), nil
}

func (s *XrayService) coreTraffic() ([]*xray.Traffic, []*xray.ClientTraffic, error) {
	if !s.IsXrayRunning() {
		err := errors.New("xray is not running")
		logger.Debug("Attempted to fetch Xray traffic, but Xray is not running:", err)
		return nil, nil, err
	}
	apiPort := currentCore().GetAPIPort()
	var trafficAPI xray.XrayAPI
	if err := trafficAPI.Init(apiPort); err != nil {
		logger.Debug("Failed to initialize Xray API:", err)
		return nil, nil, err
	}
	defer trafficAPI.Close()

	traffic, clientTraffic, err := trafficAPI.GetTraffic(true)
	if err != nil {
		logger.Debug("Failed to fetch Xray traffic:", err)
		return nil, nil, err
	}
	return traffic, clientTraffic, nil
}

// RestartXray restarts the Xray process, optionally forcing a restart even if config unchanged.
// saveTrafficBeforeStop stores the counters, which die with the core process.
func (s *XrayService) saveTrafficBeforeStop() {
	traffics, clients, err := s.GetXrayTraffic()
	if err != nil {
		return
	}
	needRestart, disabled, err := s.inboundService.AddTraffic(traffics, clients)
	if err != nil {
		logger.Warning("could not save traffic before the restart:", err)
	}
	if needRestart || disabled.Count > 0 { // the config about to start was built before this sample
		s.SetToNeedRestart()
	}
}

func (s *XrayService) RestartXray(isForce bool) error {
	lock.Lock()
	defer lock.Unlock()
	return s.restartLocked(isForce)
}

func (s *XrayService) restartLocked(isForce bool) error {
	if m, err := Cores(); err == nil && m.Maintenance("xray") {
		isManuallyStopped.Store(true)
		return fmt.Errorf("Xray maintenance active")
	}
	logger.Debug("restart Xray, force:", isForce)
	isManuallyStopped.Store(false)

	if !s.IsXrayRunning() {
		releaseRelayPorts()
	}
	awg := &awgPlan{}
	xrayConfig, plan, err := s.prepareXrayConfig(awg)
	defer panelOpenVPN.Release(plan)
	if err != nil {
		return err
	}
	s.fetchMissingGeofiles(xrayConfig)

	if s.IsXrayRunning() {
		if !isForce && p.GetConfig().Equals(xrayConfig) && !isNeedXrayRestart.Load() {
			if err := awg.apply(); err != nil {
				return err
			}
			refused.Store("") // the change that was refused has been taken back
			logger.Debug("It does not need to restart Xray")
			return s.applyExitList(xrayConfig.Exits)
		}
		if err := preflightListeners(p.GetConfig(), xrayConfig); err != nil {
			refused.Store(err.Error())
			return err
		}
		if err := xray.Validate(xrayConfig); err != nil {
			refused.Store(err.Error())
			return err // the running core keeps serving
		}
		logger.Info("restarting Xray:", restartReason(isForce, p.GetConfig().Equals(xrayConfig)))
		s.saveTrafficBeforeStop()
		p.Stop()
	}

	refused.Store("")
	publishCore(xray.NewProcess(xrayConfig))
	err = startWithOpenVPN(plan)
	if err != nil {
		s.saveTrafficBeforeStop() // the kernel interfaces count without the core
		stopAWG()
		return err
	}
	return awg.apply()
}

// restartReason says in the log why a running core is replaced.
func restartReason(isForce, sameConfig bool) string {
	switch {
	case !sameConfig:
		return "the configuration changed"
	case isForce:
		return "it was asked for"
	default:
		return "a change needs it"
	}
}

// ApplyLive pushes outbound and routing rule changes into the running core. It refuses,
// changing nothing, when the change needs a restart, and restarts if the core's API
// fails halfway.
func (s *XrayService) ApplyLive() error {
	lock.Lock()
	defer lock.Unlock()
	if !s.IsXrayRunning() {
		return errors.New("xray is not running")
	}
	awg := &awgPlan{}
	wanted, plan, err := s.prepareXrayConfig(awg)
	defer panelOpenVPN.Release(plan)
	if err != nil {
		return err
	}
	if len(awg.kernel) > 0 || amneziawgkern.GetManager().HasRunning() || len(awg.in) > 0 || amneziawgnet.GetManager().HasRunning() || len(awg.out) > 0 || amneziawgnet.GetOutboundManager().HasRunning() {
		return errors.New("restart Xray to apply AmneziaWG settings")
	}
	running := p.GetConfig()
	change, err := xray.PlanLiveChange(running, wanted)
	if err != nil {
		return fmt.Errorf("restart Xray to apply: %w", err)
	}
	if change.Empty() {
		return s.applyExitList(wanted.Exits)
	}
	// Live removal precedes replacement of routing rules. A missing target
	// can make Xray fall back to its default outbound during that window.
	for _, tag := range change.Remove {
		if strings.HasPrefix(tag, "~panel-vpn-") {
			return errors.New("restart Xray to replace inbound VPN routes")
		}
	}
	if tag := reusedTag(running, wanted); tag != "" && destination.Ready() {
		return fmt.Errorf("restart Xray to apply: %q is the name of another exit now", tag)
	}
	if err := xray.Validate(wanted); err != nil {
		return err
	}
	api := xray.XrayAPI{}
	if err = api.Init(p.GetAPIPort()); err != nil {
		return err
	}
	defer api.Close()
	held, err := holds(running, wanted, change)
	if err != nil {
		return fmt.Errorf("restart Xray to apply: %w", err)
	}
	send, err := api.PrepareLive(change)
	if err != nil {
		return err // nothing was touched
	}
	if err = holdExits(&api, held); err == nil {
		err = send()
	}
	if err != nil {
		logger.Warning("applying through the Xray API failed, restarting:", err)
		s.saveTrafficBeforeStop()
		p.Stop()
		publishCore(xray.NewProcess(wanted))
		return startWithOpenVPN(plan)
	}
	panelOpenVPN.Apply(plan)
	applied := *wanted
	applied.InboundConfigs = running.InboundConfigs // untouched, so still to be applied
	hadRules := destination.Ready()
	noteRules(&applied)
	if err := p.Applied(&applied); err != nil {
		return err
	}
	if err := s.syncExits(); err != nil { // a new exit also needs the inbound that measures it
		logger.Warning("exits need a restart of Xray:", err)
		s.SetToNeedRestart()
	}
	if !hadRules && destination.Ready() { // users that waited for the first rules
		inbounds, err := s.inboundService.GetAllInbounds()
		if err == nil {
			err = s.addDestinationUsers(inbounds)
		}
		if err != nil {
			logger.Warning("destinations need a restart of Xray:", err)
			s.SetToNeedRestart()
		}
	}
	if isNeedXrayRestart.Load() {
		return nil
	}
	// the file, unlike the snapshot, also shows the inbounds changed through the API
	file := *p.GetConfig()
	file.InboundConfigs = mergeLiveInbounds(file.InboundConfigs, wanted.InboundConfigs)
	return p.WriteSnapshot(&file)
}

// StopXray stops the running Xray process.
func (s *XrayService) StopXray() error {
	lock.Lock()
	defer lock.Unlock()
	defer panelOpenVPN.Close()
	isManuallyStopped.Store(true)
	defer stopAWG()
	logger.Debug("Attempting to stop Xray...")
	s.saveTrafficBeforeStop()
	if s.IsXrayRunning() {
		return p.Stop()
	}
	return errors.New("xray is not running")
}

// ApplyPendingRestart applies a background change. A core the admin stopped stays
// stopped, and a failed restart is tried again.
func (s *XrayService) ApplyPendingRestart(force bool) error {
	lock.Lock()
	defer lock.Unlock()
	if isManuallyStopped.Load() {
		return nil
	}
	err := s.restartLocked(force)
	if err != nil && !errors.Is(err, xray.ErrRefused) {
		s.SetToNeedRestart()
	}
	return err
}

// SetToNeedRestart marks that Xray needs to be restarted.
func (s *XrayService) SetToNeedRestart() {
	isNeedXrayRestart.Store(true)
}

// IsNeedRestartAndSetFalse checks if restart is needed and resets the flag to false.
func (s *XrayService) IsNeedRestartAndSetFalse() bool {
	return isNeedXrayRestart.CompareAndSwap(true, false)
}

// DidXrayCrash checks if Xray crashed by verifying it's not running and wasn't manually stopped.
func (s *XrayService) DidXrayCrash() bool {
	return !s.IsXrayRunning() && !isManuallyStopped.Load()
}

// lockedEmail has a slash, which no client name may have.
const lockedEmail = "/locked"

var lockedKey = sync.OnceValue(func() []byte {
	key := make([]byte, 32)
	_, _ = rand.Read(key)
	return key
})

// lockShadowsocks2022 returns a user nobody has the key of. A multi-user 2022 inbound
// left with no user at all would accept its server key, which every old link carries.
func lockShadowsocks2022(settings map[string]any) []any {
	length := map[any]int{"2022-blake3-aes-128-gcm": 16, "2022-blake3-aes-256-gcm": 32}[settings["method"]]
	if length == 0 {
		return []any{}
	}
	return []any{map[string]any{"email": lockedEmail, "password": base64.StdEncoding.EncodeToString(lockedKey()[:length])}}
}
