package service

import (
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"sync"
	"time"

	"github.com/mhsanaei/3x-ui/v2/util/common"
)

// one rotation at a time: the button and the schedule would otherwise register twice
var warpRotateLock sync.Mutex

// RotateDays is how often the WARP account is replaced, 0 for never.
func (s *WarpService) RotateDays() (int, error) {
	value, err := s.SettingService.getString("warpRotateDays")
	if err != nil {
		return 0, err
	}
	return strconv.Atoi(value)
}

// SetRotateDays sets the schedule; the first rotation is one period from now.
func (s *WarpService) SetRotateDays(days int) error {
	if days < 0 || days > 365 {
		return common.NewError("days out of range:", days)
	}
	if err := s.SettingService.setString("warpRotatedAt", strconv.FormatInt(time.Now().Unix(), 10)); err != nil {
		return err
	}
	return s.SettingService.setString("warpRotateDays", strconv.Itoa(days))
}

// RotateIfDue runs the schedule. It reports whether the Xray template changed.
func (s *WarpService) RotateIfDue() (bool, error) {
	days, err := s.RotateDays()
	if err != nil || days <= 0 {
		return false, err
	}
	data, err := s.SettingService.GetWarp()
	if err != nil || data == "" {
		return false, err
	}
	last, _ := s.SettingService.getString("warpRotatedAt")
	at, _ := strconv.ParseInt(last, 10, 64)
	if time.Since(time.Unix(at, 0)) < time.Duration(days)*24*time.Hour {
		return false, nil
	}
	return s.ChangeIP()
}

// ChangeIP replaces the WARP account with a new one, which usually brings a new exit
// address, carries a WARP+ license over, and moves the "warp" outbound to the new keys.
// On any error the old account and template stay as they were.
func (s *WarpService) ChangeIP() (bool, error) {
	warpRotateLock.Lock()
	defer warpRotateLock.Unlock()

	stored, err := s.SettingService.GetWarp()
	if err != nil {
		return false, err
	}
	var old map[string]string
	if err := json.Unmarshal([]byte(stored), &old); err != nil {
		return false, common.NewError("no WARP account:", err)
	}
	// a failed attempt waits for the next period instead of registering every hour
	if err := s.SettingService.setString("warpRotatedAt", strconv.FormatInt(time.Now().Unix(), 10)); err != nil {
		return false, err
	}

	// a free account has a license of its own too, so only the account type tells WARP+ apart
	current, err := s.GetWarpConfig()
	if err != nil {
		return false, err
	}
	var device struct {
		Account struct {
			Type string `json:"account_type"`
		} `json:"account"`
	}
	if err := json.Unmarshal([]byte(current), &device); err != nil || device.Account.Type == "" {
		return false, common.NewError("could not read the current WARP account")
	}
	plus := device.Account.Type != "free"

	key, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return false, err
	}
	secretKey := base64.StdEncoding.EncodeToString(key.Bytes())
	reg, err := s.register(base64.StdEncoding.EncodeToString(key.PublicKey().Bytes()))
	if err != nil {
		return false, err
	}
	data := reg.data(secretKey)
	data["old_private_key"] = old["private_key"]
	saved := false
	defer func() {
		if !saved { // the unused device would hold a slot of the license
			s.deleteDevice(data)
		}
	}()
	if plus {
		if err := s.applyLicense(data, old["license_key"]); err != nil {
			return false, common.NewError("the WARP+ license could not be moved, nothing changed:", err)
		}
		data["license_key"] = old["license_key"]
	}

	template, err := s.SettingService.GetXrayConfigTemplate()
	if err != nil {
		return false, err
	}
	updated, changed, err := updateWarpOutbound(UnwrapXrayTemplateConfig(template), secretKey, &reg.Config)
	if err != nil {
		return false, err
	}
	if changed {
		if err := checkWarpOutbound(context.Background(), updated); err != nil {
			return false, common.NewError("the new WARP account carries no traffic, nothing changed:", err)
		}
		if err := (&XraySettingService{}).SaveXraySetting(updated, ""); err != nil {
			return false, err
		}
	}
	saved = true
	newData, err := json.MarshalIndent(data, "", "  ")
	if err != nil {
		return changed, err
	}
	if err := s.SettingService.SetWarp(string(newData)); err != nil {
		return changed, err
	}
	if plus {
		// a license has few device slots; free the old one
		s.deleteDevice(old)
	}
	return changed, nil
}

func (s *WarpService) deleteDevice(warpData map[string]string) {
	req, err := http.NewRequest("DELETE", fmt.Sprintf("https://api.cloudflareclient.com/v0a2158/reg/%s", warpData["device_id"]), nil)
	if err != nil {
		return
	}
	req.Header.Set("Authorization", "Bearer "+warpData["access_token"])
	if resp, err := (s.client()).Do(req); err == nil {
		resp.Body.Close()
	}
}

// updateWarpOutbound gives the "warp" outbound the keys and addresses of a new device and
// leaves everything else in the template alone. Without such an outbound nothing changes.
func updateWarpOutbound(template, secretKey string, device *warpDeviceConfig) (string, bool, error) {
	var config map[string]json.RawMessage
	var outbounds []json.RawMessage
	if err := json.Unmarshal([]byte(template), &config); err != nil {
		return "", false, err
	}
	if err := json.Unmarshal(config["outbounds"], &outbounds); err != nil {
		return "", false, err
	}
	changed := false
	for i, raw := range outbounds {
		var outbound map[string]any
		if err := json.Unmarshal(raw, &outbound); err != nil {
			return "", false, err
		}
		settings, ok := outbound["settings"].(map[string]any)
		if !ok || outbound["tag"] != "warp" || outbound["protocol"] != "wireguard" {
			continue
		}
		var addresses []string
		if v4 := device.Interface.Addresses.V4; v4 != "" {
			addresses = append(addresses, v4+"/32")
		}
		if v6 := device.Interface.Addresses.V6; v6 != "" {
			addresses = append(addresses, v6+"/128")
		}
		reserved, err := base64.StdEncoding.DecodeString(device.ClientID)
		peers, _ := settings["peers"].([]any)
		if err != nil || len(addresses) == 0 || len(peers) == 0 || len(device.Peers) == 0 {
			return "", false, common.NewError("the new WARP device is incomplete")
		}
		peer, ok := peers[0].(map[string]any)
		if !ok {
			return "", false, common.NewError("the warp outbound has no usable peer")
		}
		peer["publicKey"] = device.Peers[0].PublicKey
		settings["secretKey"] = secretKey
		settings["address"] = addresses
		numbers := make([]int, len(reserved))
		for j, b := range reserved {
			numbers[j] = int(b)
		}
		settings["reserved"] = numbers
		if outbounds[i], err = json.Marshal(outbound); err != nil {
			return "", false, err
		}
		changed = true
	}
	if !changed {
		return template, false, nil
	}
	raw, err := json.Marshal(outbounds)
	if err != nil {
		return "", false, err
	}
	config["outbounds"] = raw
	out, err := json.MarshalIndent(config, "", "  ")
	return string(out), true, err
}

var rotatedWarpKeys = []string{"secretKey", "address", "reserved", "peers"}

func warpSettings(template map[string]any) map[string]any {
	outbounds, _ := template["outbounds"].([]any)
	for _, raw := range outbounds {
		outbound, _ := raw.(map[string]any)
		if outbound["tag"] == "warp" && outbound["protocol"] == "wireguard" {
			settings, _ := outbound["settings"].(map[string]any)
			return settings
		}
	}
	return nil
}

// keepRotatedWarp returns submitted with the current keys in its "warp" outbound when it
// still has the ones a rotation replaced: a page opened before the rotation must not
// put a deleted device back.
func keepRotatedWarp(submitted, stored, oldKey string) string {
	var next, current map[string]any
	if oldKey == "" || json.Unmarshal([]byte(submitted), &next) != nil || json.Unmarshal([]byte(stored), &current) != nil {
		return submitted
	}
	stale, fresh := warpSettings(next), warpSettings(current)
	if stale == nil || fresh == nil || stale["secretKey"] != oldKey || fresh["secretKey"] == oldKey {
		return submitted
	}
	for _, key := range rotatedWarpKeys {
		stale[key] = fresh[key]
	}
	out, err := json.MarshalIndent(next, "", "  ")
	if err != nil {
		return submitted
	}
	return string(out)
}
