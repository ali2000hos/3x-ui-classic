package service

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"time"

	"github.com/mhsanaei/3x-ui/v2/config"
	"github.com/mhsanaei/3x-ui/v2/database"
	"github.com/mhsanaei/3x-ui/v2/database/model"
	"github.com/mhsanaei/3x-ui/v2/logger"
	"github.com/mhsanaei/3x-ui/v2/mtproto"
	"github.com/mhsanaei/3x-ui/v2/sidecar"
	"github.com/mhsanaei/3x-ui/v2/xray"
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
		spent := func(email string) bool {
			return slices.ContainsFunc(inbound.ClientStats, func(c xray.ClientTraffic) bool {
				return c.Email == email && !c.Enable
			})
		}
		if instance, ok := mtproto.FromInbound(inbound, func(email string) bool { return !spent(email) }); ok {
			instances = append(instances, instance)
		}
	}
	return instances, nil
}

// mtprotoRetry keeps a failing download from being tried every few seconds.
var mtprotoRetry time.Time

// ReconcileMTProto brings the mtg processes in line with the database. The program
// is downloaded the first time an inbound needs it. Only the job calls this.
func ReconcileMTProto() {
	instances, err := mtprotoInstances()
	if err != nil {
		logger.Warning("mtproto:", err)
		return
	}
	binary, err := filepath.Abs(filepath.Join(config.GetBinFolderPath(), mtproto.BinaryName()))
	if err != nil {
		logger.Warning("mtproto:", err)
		return
	}
	if len(instances) > 0 {
		if time.Now().Before(mtprotoRetry) {
			return
		}
		release, ok := mtproto.ReleaseFor(runtime.GOOS, runtime.GOARCH)
		if !ok {
			logger.Warning("mtproto: mtg-multi has no release for this platform")
			mtprotoRetry = time.Now().Add(time.Hour)
			return
		}
		if err := sidecar.Fetch(panelHTTPClient(5*time.Minute), release, binary); err != nil {
			logger.Warning("mtproto: could not get mtg-multi:", err)
			mtprotoRetry = time.Now().Add(5 * time.Minute)
			return
		}
	}
	mtproto.Default.Reconcile(binary, instances)
}
