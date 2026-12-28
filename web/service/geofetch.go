package service

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/mhsanaei/3x-ui/v2/config"
	"github.com/mhsanaei/3x-ui/v2/logger"
	"github.com/mhsanaei/3x-ui/v2/xray"
)

// regionalGeofiles are fetched when a config names one that is not there; geoip.dat
// and geosite.dat always ship with the panel.
var regionalGeofiles = []string{"geoip_IR.dat", "geosite_IR.dat", "geoip_RU.dat", "geosite_RU.dat"}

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
			if err := downloadGeofile(geoURL(geofileAllowlist[name]), filepath.Join(folder, name)); err != nil {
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

// A source override selects only a known repository, never a caller-provided URL.
func geoURL(entry geofileEntry) string {
	if strings.EqualFold(os.Getenv("XUI_IR_GEO_SOURCE"), "FDeghy") && strings.HasSuffix(entry.FileName, "_IR.dat") {
		return strings.Replace(entry.URL, "/chocolate4u/", "/FDeghy/", 1)
	}
	return entry.URL
}

func bundledOrInstalled(folder, name string) bool {
	if !slices.Contains(regionalGeofiles, name) {
		return true
	}
	_, err := os.Stat(filepath.Join(folder, name))
	return !os.IsNotExist(err)
}
