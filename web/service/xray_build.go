package service

import (
	"context"
	"errors"
	"fmt"
	"os/exec"
	"strings"
	"sync"
	"time"

	"github.com/mhsanaei/3x-ui/v2/database"
	"github.com/mhsanaei/3x-ui/v2/logger"
	"github.com/mhsanaei/3x-ui/v2/xray"
)

// Serialize build switches with the official downloader (which also takes lock).
var xrayBuildMu sync.Mutex

const quotaBuildKey = "xrayQuotaBuildSHA256"

func (s *ServerService) XrayBuild() map[string]any {
	selected := "official"
	if xray.QuotaSelected.Load() {
		selected = "quota"
	}
	return map[string]any{"selected": selected, "available": xray.QuotaAvailable(),
		"running": s.xrayService.IsXrayRunning(), "version": "26.12.22 + #7797"}
}

func checkBuild(quota bool) error {
	path, err := xray.ServerBinary(quota)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, path, "version").Output()
	fields := strings.Fields(string(out))
	if err != nil || len(fields) < 2 || fields[0] != "Xray" || !supportedXrayVersion(fields[1]) {
		return errors.New("Xray build is unavailable or incompatible")
	}
	return nil
}

// The gRPC check does not reset counters. Starting a process alone does not prove readiness.
func checkStartedCore() error {
	var api xray.XrayAPI
	defer api.Close()
	deadline := time.Now().Add(10 * time.Second)
	for p.IsRunning() && time.Now().Before(deadline) {
		// Unavailable invalidates the shared connection while the listener starts.
		if err := api.Init(p.GetAPIPort()); err != nil {
			return err
		}
		if _, _, err := api.GetTraffic(false); err == nil {
			return nil
		}
		time.Sleep(150 * time.Millisecond)
	}
	return errors.New("Xray failed its startup check")
}

func (s *ServerService) SwitchXrayBuild(build string) error {
	if build != "quota" && build != "official" {
		return errors.New("unknown Xray build")
	}
	xrayBuildMu.Lock()
	defer xrayBuildMu.Unlock()
	lock.Lock()
	defer lock.Unlock()
	quota := build == "quota"
	previous := xray.QuotaSelected.Load()
	if previous == quota {
		return nil
	}
	if err := checkBuild(quota); err != nil {
		return err
	}
	if quota {
		if err := checkBuild(false); err != nil {
			return fmt.Errorf("official rollback unavailable: %w", err)
		}
	}
	old := p
	running := s.xrayService.IsXrayRunning()
	xray.QuotaSelected.Store(quota)
	var err error
	if running {
		if err = s.xrayService.restartLocked(true); err == nil {
			err = checkStartedCore()
		}
	}
	if err == nil {
		digest := ""
		if quota {
			digest = xray.QuotaSHA256
		}
		err = s.settingService.saveSetting(quotaBuildKey, digest)
	}
	if err != nil {
		xray.QuotaSelected.Store(previous)
		if running && (p != old || !old.IsRunning()) {
			rollback := s.xrayService.restartLocked(true)
			if rollback == nil {
				rollback = checkStartedCore()
			}
			if rollback != nil {
				return errors.Join(err, fmt.Errorf("Xray rollback failed: %w", rollback))
			}
		}
	}
	return err
}

// Approval applies only to the exact bundled binary selected by the administrator.
func (s *XrayService) StartSelectedXray() error {
	lock.Lock()
	defer lock.Unlock()
	row, err := s.settingService.getSetting(quotaBuildKey)
	if err != nil && !database.IsNotFound(err) {
		return err
	}
	selected := row != nil && row.Value != "" && row.Value == xray.QuotaSHA256 && checkBuild(true) == nil
	xray.QuotaSelected.Store(selected)
	if row != nil && row.Value != "" && !selected {
		logger.Warning("Approved Xray build changed or unavailable, using official Xray")
		if e := s.settingService.saveSetting(quotaBuildKey, ""); e != nil {
			logger.Warning("Could not clear Xray build choice: ", e)
		}
	}
	if !selected {
		return s.restartLocked(true)
	}
	if m, e := Cores(); e == nil && m.Maintenance("xray") {
		return s.restartLocked(true)
	}
	if err = s.restartLocked(true); err == nil {
		err = checkStartedCore()
	}
	if err == nil {
		return nil
	}
	logger.Warning("Optional Xray startup failed, restoring official build: ", err)
	xray.QuotaSelected.Store(false)
	if e := s.settingService.saveSetting(quotaBuildKey, ""); e != nil {
		logger.Warning("Could not clear Xray build choice: ", e)
	}
	return s.restartLocked(true)
}
