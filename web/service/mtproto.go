package service

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/mhsanaei/3x-ui/v2/coremgr"
	"github.com/mhsanaei/3x-ui/v2/database"
	"github.com/mhsanaei/3x-ui/v2/database/model"
	"github.com/mhsanaei/3x-ui/v2/logger"
	"github.com/mhsanaei/3x-ui/v2/mtproto"
)

// mtprotoSecretFor makes a FakeTLS secret for a client of the inbound: "ee", 16
// random bytes and the inbound's cover domain.
func mtprotoSecretFor(settings string) string {
	var parsed struct {
		FakeTLSDomain string `json:"fakeTlsDomain"`
	}
	_ = json.Unmarshal([]byte(settings), &parsed)
	domain := strings.TrimSpace(parsed.FakeTLSDomain)
	if domain == "" {
		domain = "www.cloudflare.com"
	}
	random := make([]byte, 16)
	_, _ = rand.Read(random)
	return "ee" + hex.EncodeToString(random) + hex.EncodeToString([]byte(domain))
}

// mtprotoInstances is what should be running: the enabled MTProto inbounds with
// the clients that are enabled and neither expired nor out of traffic.
func mtprotoInstances() ([]mtproto.Instance, error) {
	var inbounds []*model.Inbound
	err := database.GetDB().Model(model.Inbound{}).Preload("ClientStats").
		Where("protocol = ? AND enable = ?", model.MTProto, true).Order("id").Find(&inbounds).Error
	if err != nil {
		return nil, err
	}
	var instances []mtproto.Instance
	for _, inbound := range inbounds {
		now := time.Now().UnixMilli()
		if inbound.ExpiryTime > 0 && inbound.ExpiryTime <= now || inbound.Total > 0 && inbound.Up+inbound.Down >= inbound.Total {
			continue
		}
		spent := make(map[string]bool, len(inbound.ClientStats))
		for _, c := range inbound.ClientStats {
			spent[c.Email] = !c.Enable || c.ExpiryTime > 0 && c.ExpiryTime <= now || c.Total > 0 && c.Up+c.Down >= c.Total
		}
		if instance, ok := mtproto.FromInbound(inbound, func(email string) bool { return !spent[email] }); ok {
			instances = append(instances, instance)
		}
	}
	return instances, nil
}

var telegramLock sync.Mutex

// guarded by telegramLock
var telegramSetup struct {
	busy  bool
	retry time.Time // keeps a failing download from being tried every few seconds
	told  string    // the reason last logged for enabled inbounds that do not run
}

// telegramDown logs why enabled inbounds do not run, once for each change of reason.
func telegramDown(reason string) {
	if reason != "" && reason != telegramSetup.told {
		logger.Warning("MTProto inbounds are not running:", reason)
	}
	telegramSetup.told = reason
}

// ReconcileMTProto brings the Telemt processes in line with the database.
func ReconcileMTProto() {
	telegramLock.Lock()
	defer telegramLock.Unlock()
	m, e := Cores()
	if e != nil {
		return
	}
	mtproto.Default.Sweep(m.TelegramDir()) // also when nothing is to run any more
	instances, e := mtprotoInstances()
	if e != nil {
		logger.Warning("Telemt database unavailable")
		return
	}
	if len(instances) == 0 {
		telegramDown("")
		mtproto.Default.Reconcile("", nil)
		return
	}
	binary, e := m.TelegramBinary()
	if e != nil || binary == "" {
		mtproto.Default.Reconcile("", nil)
		switch {
		case e != nil:
			telegramDown("Telemt cannot be used: " + e.Error())
		case m.Maintenance("telemt"):
			telegramDown("Telemt is paused for maintenance")
		case !m.TelegramUndecided():
			telegramDown("Telemt is turned off in Core Manager")
		case !m.TelegramAvailable():
			telegramDown("Telemt has no release for this platform (" + runtime.GOOS + "/" + runtime.GOARCH + "), only for Linux on amd64 and arm64")
		default:
			telegramDown("installing Telemt")
			setupTelegram(m)
		}
		return
	}
	telegramDown("")
	mtproto.Default.Reconcile(binary, instances)
}

// setupTelegram fetches Telemt in the background for inbounds that ran without any
// choice of a version before. Calling code holds telegramLock.
func setupTelegram(m *coremgr.Manager) {
	if telegramSetup.busy || time.Now().Before(telegramSetup.retry) {
		return
	}
	telegramSetup.busy = true
	go func() {
		err := m.DefaultTelegram(context.Background(), panelHTTPClient(5*time.Minute))
		telegramLock.Lock()
		telegramSetup.busy = false
		if err != nil {
			telegramSetup.retry = time.Now().Add(5 * time.Minute)
			logger.Warning("could not install Telemt, trying again in 5 minutes:", err)
		}
		telegramLock.Unlock()
		if err == nil {
			ReconcileMTProto()
		}
	}()
}
