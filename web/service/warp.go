package service

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"time"

	"github.com/mhsanaei/3x-ui/v2/util/common"
)

// WarpService provides business logic for Cloudflare WARP integration.
// It manages WARP configuration and connectivity settings.
type WarpService struct {
	SettingService
}

// client reaches Cloudflare's account service through the outbound chosen for the panel's
// own requests: some networks block that service. WARP itself cannot carry its own repair.
func (s *WarpService) client() *http.Client {
	if tag, err := s.SettingService.GetPanelOutbound(); err != nil || tag == "warp" {
		return externalClient(15 * time.Second)
	}
	return panelHTTPClient(15 * time.Second)
}

func (s *WarpService) GetWarpData() (string, error) {
	warp, err := s.SettingService.GetWarp()
	if err != nil {
		return "", err
	}
	return warp, nil
}

func (s *WarpService) DelWarpData() error {
	return errors.Join(s.SettingService.SetWarp(""), s.SettingService.setString("warpScanDevice", ""))
}

func (s *WarpService) GetWarpConfig() (string, error) {
	var warpData map[string]string
	warp, err := s.SettingService.GetWarp()
	if err != nil {
		return "", err
	}
	err = json.Unmarshal([]byte(warp), &warpData)
	if err != nil {
		return "", err
	}

	url := fmt.Sprintf("https://api.cloudflareclient.com/v0a2158/reg/%s", warpData["device_id"])

	req, err := http.NewRequest("GET", url, nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("Authorization", "Bearer "+warpData["access_token"])

	client := s.client()
	resp, err := client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	buffer := &bytes.Buffer{}
	_, err = buffer.ReadFrom(resp.Body)
	if err != nil {
		return "", err
	}

	return buffer.String(), nil
}

// warpRegistration is what Cloudflare answers to a new device.
type warpRegistration struct {
	ID      string `json:"id"`
	Token   string `json:"token"`
	Account struct {
		License string `json:"license"`
	} `json:"account"`
	Config warpDeviceConfig `json:"config"`
	raw    []byte
}

type warpDeviceConfig struct {
	ClientID  string `json:"client_id"`
	Interface struct {
		Addresses struct {
			V4 string `json:"v4"`
			V6 string `json:"v6"`
		} `json:"addresses"`
	} `json:"interface"`
	Peers []struct {
		PublicKey string `json:"public_key"`
	} `json:"peers"`
}

// register creates a new WARP device. It stores nothing.
func (s *WarpService) register(publicKey string) (*warpRegistration, error) {
	hostName, _ := os.Hostname()
	data, err := json.Marshal(map[string]string{
		"key": publicKey, "tos": time.Now().UTC().Format("2006-01-02T15:04:05.000Z"),
		"type": "PC", "model": "x-ui", "name": hostName,
	})
	if err != nil {
		return nil, err
	}

	req, err := http.NewRequest("POST", "https://api.cloudflareclient.com/v0a2158/reg", bytes.NewBuffer(data))
	if err != nil {
		return nil, err
	}

	req.Header.Add("CF-Client-Version", "a-7.21-0721")
	req.Header.Add("Content-Type", "application/json")

	client := s.client()
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	buffer := &bytes.Buffer{}
	_, err = buffer.ReadFrom(resp.Body)
	if err != nil {
		return nil, err
	}
	return parseWarpRegistration(buffer.Bytes())
}

func parseWarpRegistration(body []byte) (*warpRegistration, error) {
	reg := &warpRegistration{raw: body}
	if err := json.Unmarshal(body, reg); err != nil {
		return nil, err
	}
	if reg.ID == "" || reg.Token == "" || reg.Account.License == "" {
		return nil, common.NewError("WARP registration refused:", string(body[:min(len(body), 300)]))
	}
	return reg, nil
}

// data is the account in the shape the panel stores.
func (r *warpRegistration) data(secretKey string) map[string]string {
	return map[string]string{
		"access_token": r.Token, "device_id": r.ID, "license_key": r.Account.License, "private_key": secretKey,
	}
}

func (s *WarpService) RegWarp(secretKey string, publicKey string) (string, error) {
	reg, err := s.register(publicKey)
	if err != nil {
		return "", err
	}

	warpData, err := json.MarshalIndent(reg.data(secretKey), "", "  ")
	if err != nil {
		return "", err
	}

	if err := s.SettingService.SetWarp(string(warpData)); err != nil {
		return "", err
	}

	return fmt.Sprintf("{\n  \"data\": %s,\n  \"config\": %s\n}", warpData, reg.raw), nil
}

func (s *WarpService) SetWarpLicense(license string) (string, error) {
	var warpData map[string]string
	warp, err := s.SettingService.GetWarp()
	if err != nil {
		return "", err
	}
	err = json.Unmarshal([]byte(warp), &warpData)
	if err != nil {
		return "", err
	}

	if err := s.applyLicense(warpData, license); err != nil {
		return "", err
	}

	warpData["license_key"] = license
	newWarpData, err := json.MarshalIndent(warpData, "", "  ")
	if err != nil {
		return "", err
	}
	s.SettingService.SetWarp(string(newWarpData))

	return string(newWarpData), nil
}

// applyLicense binds the device in warpData to a WARP+ license.
func (s *WarpService) applyLicense(warpData map[string]string, license string) error {
	url := fmt.Sprintf("https://api.cloudflareclient.com/v0a2158/reg/%s/account", warpData["device_id"])
	data, err := json.Marshal(map[string]string{"license": license})
	if err != nil {
		return err
	}

	req, err := http.NewRequest("PUT", url, bytes.NewBuffer(data))
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+warpData["access_token"])

	client := s.client()
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	var response struct {
		Success *bool `json:"success"`
		Errors  []struct {
			Code    any    `json:"code"`
			Message string `json:"message"`
		} `json:"errors"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&response); err != nil {
		return err
	}
	if resp.StatusCode != http.StatusOK || (response.Success != nil && !*response.Success) {
		if len(response.Errors) > 0 {
			return common.NewError(response.Errors[0].Code, response.Errors[0].Message)
		}
		return common.NewError("WARP license refused:", resp.Status)
	}
	return nil
}
