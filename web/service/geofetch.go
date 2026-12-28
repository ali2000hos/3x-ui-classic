package service

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"time"

	"github.com/mhsanaei/3x-ui/v2/config"
	"github.com/mhsanaei/3x-ui/v2/logger"
	"github.com/mhsanaei/3x-ui/v2/xray"
)

// regionalGeofiles are fetched when a config names one that is not there; geoip.dat
// and geosite.dat always ship with the panel.
var regionalGeofiles = []string{"geoip_IR.dat", "geosite_IR.dat", "geoip_RU.dat", "geosite_RU.dat", "geoip_FDeghy.dat", "geosite_FDeghy.dat", "iran.dat"}

var geoFetch struct {
	sync.Mutex
	busy   bool
	failed time.Time
}

// missingGeofiles lists the regional files the config names (in any rule, "!ext:",
// DNS or sniffing entry) that are not in folder.
func missingGeofiles(configJSON []byte, folder string) []string {
	var missing []string
	for _, name := range regionalGeofiles {
		if !bytes.Contains(configJSON, []byte(name)) {
			continue
		}
		if _, err := os.Stat(filepath.Join(folder, name)); os.IsNotExist(err) {
			missing = append(missing, name)
		}
	}
	return missing
}

// fetchMissingGeofiles downloads them in the background and asks for a restart when
// they have arrived. A core that is running keeps its old config meanwhile.
func (s *XrayService) fetchMissingGeofiles(xrayConfig *xray.Config) {
	data, err := json.Marshal(xrayConfig)
	if err != nil {
		return
	}
	folder := config.GetBinFolderPath()
	missing := missingGeofiles(data, folder)
	if len(missing) == 0 {
		return
	}

	geoFetch.Lock()
	defer geoFetch.Unlock()
	// a core that cannot start is retried every few seconds: do not download that often
	if geoFetch.busy || time.Since(geoFetch.failed) < 5*time.Minute {
		return
	}
	geoFetch.busy = true
	go func() {
		var failure error
		for _, name := range missing {
			logger.Infof("Downloading %s, which the Xray config needs", name)
			if err := downloadGeofile(geofileAllowlist[name].URL, filepath.Join(folder, name)); err != nil {
				logger.Warning(err)
				failure = err
			}
		}
		geoFetch.Lock()
		geoFetch.busy = false
		if failure != nil {
			geoFetch.failed = time.Now()
		}
		geoFetch.Unlock()
		if failure == nil {
			s.SetToNeedRestart()
		}
	}()
}

func bundledOrInstalled(folder, name string) bool {
	if !slices.Contains(regionalGeofiles, name) {
		return true
	}
	_, err := os.Stat(filepath.Join(folder, name))
	return !os.IsNotExist(err)
}
