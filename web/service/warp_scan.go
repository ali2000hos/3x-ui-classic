package service

import (
	"cmp"
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	mrand "math/rand/v2"
	"net/http"
	"net/url"
	"os"
	"runtime"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/mhsanaei/3x-ui/v2/logger"
	"github.com/mhsanaei/3x-ui/v2/util/common"
	"github.com/mhsanaei/3x-ui/v2/util/json_util"
	"github.com/mhsanaei/3x-ui/v2/xray"
)

// The scan answers "which WARP address works from this server?". A temporary Xray sends
// real requests through WireGuard outbounds with the settings the "warp" outbound gets
// afterwards, so a result holds for that outbound. Ideas from warpscout, Aether,
// BPB-Warp-Scanner and LxBox, see docs/CREDITS.md.
const (
	warpScanLimit   = 50 * time.Second // for finding addresses, the last check comes on top
	warpScanTry     = 5 * time.Second
	warpScanWanted  = 5
	warpScanChecks  = 10
	warpTraceURL    = "https://1.1.1.1/cdn-cgi/trace" // an address, so poisoned DNS does not matter
	warpScanMTU     = 1280
	warpDeviceStale = 24 * time.Hour
)

// Networks whose addresses all answer for WARP, one address of each is tried per round.
var warpScanNets = []string{"162.159.192", "188.114.96", "8.6.112", "188.114.97", "8.47.69", "162.159.195", "188.114.98",
	"188.114.99", "8.34.70", "8.34.146", "8.35.211", "8.39.125", "8.39.204", "8.39.214"}

var (
	warpMainPorts  = []int{2408, 500, 1701, 4500}
	warpOtherPorts = []int{854, 859, 864, 878, 880, 890, 891, 894, 903, 908, 928, 934, 939, 942, 943, 945, 946, 955, 968, 987, 988,
		1002, 1010, 1014, 1018, 1070, 1074, 1180, 1387, 1843, 2371, 2506, 3138, 3476, 3581, 3854, 4177, 4198, 4233, 5279, 5956,
		7103, 7152, 7156, 7281, 7559, 8319, 8742, 8854, 8886}
)

// WarpEndpoint is an address that carried traffic, with the Final Mask it needs.
type WarpEndpoint struct {
	Endpoint  string         `json:"endpoint"`
	Noise     string         `json:"noise"`
	Mask      map[string]any `json:"mask,omitempty"`
	LatencyMs int64          `json:"latencyMs"`
	Failed    int            `json:"failed"` // of warpScanChecks requests
}

type WarpScanState struct {
	Running bool           `json:"running"`
	Tried   int            `json:"tried"`
	Found   int            `json:"found"`
	Reason  string         `json:"reason"` // blocked, unstable, shared or an error
	Results []WarpEndpoint `json:"results"`
}

var warpScan struct {
	sync.Mutex
	state WarpScanState
}

func (s *WarpService) ScanStatus() WarpScanState {
	warpScan.Lock()
	defer warpScan.Unlock()
	state := warpScan.state
	state.Results = slices.Clone(state.Results)
	return state
}

func updateWarpScan(change func(*WarpScanState)) {
	warpScan.Lock()
	defer warpScan.Unlock()
	change(&warpScan.state)
}

// StartScan begins a scan unless one is running. With useLive it may take the keys of the
// live outbound, which stops that outbound until the scan ends.
func (s *WarpService) StartScan(useLive bool) WarpScanState {
	started := false
	updateWarpScan(func(state *WarpScanState) {
		if started = !state.Running; started {
			*state = WarpScanState{Running: true}
		}
	})
	if started {
		go func() {
			defer updateWarpScan(func(state *WarpScanState) { state.Running = false })
			defer common.Recover("WARP scan")
			results, err := s.scan(context.Background(), useLive)
			updateWarpScan(func(state *WarpScanState) {
				state.Results = results
				if err != nil {
					state.Reason = err.Error()
				}
			})
		}()
	}
	return s.ScanStatus()
}

// warpNoise is sent before each handshake. The form of the outbound can edit both kinds.
func warpNoise(kind string) map[string]any {
	random := func(count int, size string) (items []any) {
		for range count {
			items = append(items, map[string]any{"type": "array", "rand": size, "randRange": "0-255", "delay": "1-5"})
		}
		return items
	}
	var items []any
	switch kind {
	case "random":
		items = random(5, "50-100")
	case "dns": // looks like the answer to a name lookup
		id := make([]byte, 2)
		_, _ = rand.Read(id)
		items = append([]any{map[string]any{"type": "hex", "delay": "1-5",
			"packet": fmt.Sprintf("%x", id) + "858000010001000000000669636c6f756403636f6d0000010001c00c000100010000105a00044d583737"}}, random(6, "10-50")...)
	default:
		return nil
	}
	return map[string]any{"udp": []any{map[string]any{"type": "noise", "settings": map[string]any{"reset": 3, "noise": items}}}}
}

func warpCandidates(round int, noise string, ports []int) []WarpEndpoint {
	mask := warpNoise(noise)
	var out []WarpEndpoint
	for i, network := range warpScanNets {
		port := ports[(i+round)%len(ports)]
		if len(ports) > len(warpMainPorts) {
			port = ports[mrand.IntN(len(ports))]
		}
		out = append(out, WarpEndpoint{Endpoint: fmt.Sprintf("%s.%d:%d", network, 1+mrand.IntN(254), port), Noise: noise, Mask: mask})
	}
	return out
}

func (s *WarpService) scan(ctx context.Context, useLive bool) ([]WarpEndpoint, error) {
	settings, stored, err := s.scanDevice(useLive)
	if err != nil {
		return nil, err
	}
	find, cancel := context.WithTimeout(ctx, warpScanLimit)
	defer cancel()
	var good []WarpEndpoint
	try := func(list []WarpEndpoint) error {
		ok := make([]bool, len(list))
		err := probeWarp(find, warpOutbounds(settings, list), func(i int, client *http.Client) {
			start := time.Now()
			_, traceErr := warpTrace(find, client)
			list[i].LatencyMs, ok[i] = time.Since(start).Milliseconds(), traceErr == nil
		})
		for i := range list {
			if ok[i] {
				good = append(good, list[i])
			}
		}
		updateWarpScan(func(state *WarpScanState) { state.Tried += len(list); state.Found = len(good) })
		return err
	}
	rounds := []struct {
		noise string
		ports []int
	}{{"", warpMainPorts}, {"random", warpMainPorts}, {"dns", warpMainPorts}, {"random", warpOtherPorts}, {"", warpOtherPorts}}
	for n, round := range rounds {
		for extra := 0; extra < 2 && len(good) < warpScanWanted && (extra == 0 || len(good) > 0) && find.Err() == nil; extra++ {
			if err := try(warpCandidates(n+extra, round.noise, round.ports)); err != nil && find.Err() == nil {
				return nil, err
			}
		}
		if len(good) > 0 {
			break
		}
	}
	if len(good) == 0 {
		if time.Since(stored) > warpDeviceStale { // Cloudflare may have dropped the device
			_ = s.SettingService.setString("warpScanDevice", "")
		}
		return nil, errors.New("blocked")
	}
	slices.SortFunc(good, func(a, b WarpEndpoint) int { return cmp.Compare(a.LatencyMs, b.LatencyMs) })
	return checkWarpEndpoints(ctx, settings, good[:min(len(good), warpScanWanted)])
}

// checkWarpEndpoints drops addresses that connect and are cut soon after, as filtering often does.
func checkWarpEndpoints(ctx context.Context, settings string, list []WarpEndpoint) ([]WarpEndpoint, error) {
	cut := make([]bool, len(list))
	err := probeWarp(ctx, warpOutbounds(settings, list), func(i int, client *http.Client) {
		_, _ = warpTrace(ctx, client) // sets the tunnel up
		var total time.Duration
		last := 0
		for range warpScanChecks {
			time.Sleep(300 * time.Millisecond)
			start := time.Now()
			if _, err := warpTrace(ctx, client); err != nil {
				list[i].Failed++
				last++
				if last == 3 {
					break
				}
				continue
			}
			last = 0
			total += time.Since(start)
		}
		cut[i] = last > 1 || list[i].Failed > 2
		if done := warpScanChecks - list[i].Failed; done > 0 {
			list[i].LatencyMs = (total / time.Duration(done)).Milliseconds()
		}
	})
	if err != nil {
		return nil, err
	}
	var out []WarpEndpoint
	for i := range list {
		if !cut[i] {
			out = append(out, list[i])
		}
	}
	if len(out) == 0 {
		return nil, errors.New("unstable")
	}
	slices.SortFunc(out, func(a, b WarpEndpoint) int {
		return cmp.Or(cmp.Compare(a.Failed, b.Failed), cmp.Compare(a.LatencyMs, b.LatencyMs))
	})
	return out, nil
}

// scanDevice returns WireGuard settings for the scan and when they were made. The scan has
// a WARP device of its own: a second session on the live keys cuts the live tunnel.
func (s *WarpService) scanDevice(useLive bool) (string, time.Time, error) {
	var device struct {
		Created  int64
		Settings json.RawMessage
	}
	if raw, err := s.SettingService.getString("warpScanDevice"); err == nil && json.Unmarshal([]byte(raw), &device) == nil && len(device.Settings) > 0 {
		return string(device.Settings), time.Unix(device.Created, 0), nil
	}
	key, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return "", time.Time{}, err
	}
	reg, regErr := s.register(base64.StdEncoding.EncodeToString(key.PublicKey().Bytes()))
	template := fmt.Sprintf(`{"outbounds":[{"tag":"warp","protocol":"wireguard","settings":{"mtu":%d,"noKernelTun":true,"peers":[{}]}}]}`, warpScanMTU)
	if regErr == nil {
		template, _, err = updateWarpOutbound(template, base64.StdEncoding.EncodeToString(key.Bytes()), &reg.Config)
	} else {
		logger.Warning("WARP scan: no device of its own:", regErr)
		template, err = s.SettingService.GetXrayConfigTemplate()
	}
	if err != nil {
		return "", time.Time{}, err
	}
	outbound := findWarpOutbound(UnwrapXrayTemplateConfig(template))
	if outbound == nil {
		return "", time.Time{}, regErr // no live outbound to fall back on
	}
	if regErr != nil && !useLive {
		return "", time.Time{}, errors.New("shared")
	}
	settings := outbound["settings"].(map[string]any)
	settings["mtu"], settings["noKernelTun"] = warpScanMTU, true
	raw, err := json.Marshal(settings)
	if err != nil || regErr != nil {
		return string(raw), time.Now(), err
	}
	device.Created, device.Settings = time.Now().Unix(), raw
	saved, err := json.Marshal(device)
	if err == nil {
		err = s.SettingService.setString("warpScanDevice", string(saved))
	}
	return string(raw), time.Now(), err
}

// findWarpOutbound returns the usable "warp" WireGuard outbound of a template, or nil.
func findWarpOutbound(template string) map[string]any {
	var config struct{ Outbounds []map[string]any }
	if json.Unmarshal([]byte(template), &config) != nil {
		return nil
	}
	for _, outbound := range config.Outbounds {
		settings, _ := outbound["settings"].(map[string]any)
		peers, _ := settings["peers"].([]any)
		if outbound["tag"] == "warp" && outbound["protocol"] == "wireguard" && len(peers) > 0 {
			if _, ok := peers[0].(map[string]any); ok {
				return outbound
			}
		}
	}
	return nil
}

func warpOutbounds(settings string, list []WarpEndpoint) []map[string]any {
	out := make([]map[string]any, len(list))
	for i, e := range list {
		var own map[string]any
		_ = json.Unmarshal([]byte(settings), &own) // a copy for each
		own["peers"].([]any)[0].(map[string]any)["endpoint"] = e.Endpoint
		out[i] = map[string]any{"protocol": "wireguard", "settings": own}
		if e.Mask != nil {
			out[i]["streamSettings"] = map[string]any{"finalmask": e.Mask}
		}
	}
	return out
}

// probeWarp runs a temporary Xray with the outbounds and calls probe for each at the same
// time, with a client that leaves through that outbound only.
func probeWarp(ctx context.Context, outbounds []map[string]any, probe func(i int, client *http.Client)) error {
	port, err := findAvailablePort()
	if err != nil {
		return err
	}
	password := rand.Text()
	accounts, rules := []any{}, []any{}
	all := []any{map[string]any{"tag": "none", "protocol": "blackhole"}} // the first one gets unmatched traffic
	for i, outbound := range outbounds {
		name := fmt.Sprintf("e%d", i)
		outbound = maps.Clone(outbound)
		outbound["tag"] = name
		all = append(all, outbound)
		accounts = append(accounts, map[string]any{"user": name, "pass": password})
		rules = append(rules, map[string]any{"type": "field", "user": []string{name}, "outboundTag": name})
	}
	raw := func(v any) json_util.RawMessage {
		b, _ := json.Marshal(v)
		return b
	}
	path, err := createTestConfigPath()
	if err != nil {
		return err
	}
	defer os.Remove(path)
	process := xray.NewTestProcess(&xray.Config{
		LogConfig: json_util.RawMessage(`{"loglevel":"warning","access":"none","error":"none"}`),
		InboundConfigs: []xray.InboundConfig{{Tag: "scan", Listen: json_util.RawMessage(`"127.0.0.1"`), Port: port, Protocol: "socks",
			Settings: raw(map[string]any{"auth": "password", "accounts": accounts})}},
		OutboundConfigs: raw(all),
		RouterConfig:    raw(map[string]any{"domainStrategy": "AsIs", "rules": rules}),
		Policy:          json_util.RawMessage(`{}`), Stats: json_util.RawMessage(`{}`),
	}, path)
	if err := process.Start(); err != nil {
		return err
	}
	defer runtime.KeepAlive(process) // or GC could stop it early
	defer process.Stop()
	if err := waitForPort(ctx, port, 10*time.Second); err != nil {
		return err
	}
	var wg sync.WaitGroup
	for i := range outbounds {
		wg.Go(func() {
			time.Sleep(time.Duration(i) * 50 * time.Millisecond)
			transport := &http.Transport{Proxy: http.ProxyURL(&url.URL{Scheme: "socks5", Host: fmt.Sprintf("127.0.0.1:%d", port),
				User: url.UserPassword(fmt.Sprintf("e%d", i), password)})}
			defer transport.CloseIdleConnections()
			probe(i, &http.Client{Transport: transport, Timeout: warpScanTry})
		})
	}
	wg.Wait()
	return nil
}

// warpTrace returns the exit address, and an error unless the answer came through WARP.
func warpTrace(ctx context.Context, client *http.Client) (string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, warpTraceURL, nil)
	if err != nil {
		return "", err
	}
	resp, err := client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 4096))
	if err != nil {
		return "", err
	}
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), "\nwarp=on") && !strings.Contains(string(body), "\nwarp=plus") {
		return "", errors.New("the answer did not come through WARP")
	}
	ip, _ := parseEgress(string(body))
	return ip, nil
}

// checkWarpOutbound fails when no request passes through the "warp" outbound of a template.
// The other outbounds come along, since WARP can be chained behind one of them.
func checkWarpOutbound(ctx context.Context, template string) error {
	outbound := findWarpOutbound(template)
	if outbound == nil {
		return nil
	}
	var config struct{ Outbounds json.RawMessage }
	if err := json.Unmarshal([]byte(template), &config); err != nil {
		return err
	}
	raw, err := json.Marshal(outbound)
	if err != nil {
		return err
	}
	var result *TestOutboundResult
	for range 3 {
		if result = (&OutboundService{}).ProbeOutbound(ctx, string(raw), warpTraceURL, string(config.Outbounds), "full"); result.Success {
			return nil
		}
		time.Sleep(time.Second)
	}
	return errors.New(cmp.Or(result.Error, result.Category))
}
