package service

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestMissingGeofiles(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "geoip_IR.dat"), []byte("x"), 0o644)
	config := `{"routing":{"rules":[{"ip":["ext:geoip_IR.dat:ir","!ext:geoip_RU.dat:ru"]}]},
		"dns":{"servers":[{"domains":["ext:geosite_IR.dat:ir"]}]},"geodata":{"assets":[{"url":"https://x/geosite.dat","file":"geosite.dat"}]}}`
	got := strings.Join(missingGeofiles([]byte(config), dir), ",")
	if got != "geosite_IR.dat,geoip_RU.dat" {
		t.Error(got)
	}
	for _, name := range regionalGeofiles {
		if geofileAllowlist[name].URL == "" {
			t.Error("no source for", name)
		}
	}
}
