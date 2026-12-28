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

func TestRegionalGeoRefreshAndSource(t *testing.T) {
	dir := t.TempDir()
	const f = "geoip_IR.dat"
	if bundledOrInstalled(dir, f) || !bundledOrInstalled(dir, "geoip.dat") {
		t.Fatal("uninstalled regional file in update batch")
	}
	if err := os.WriteFile(filepath.Join(dir, f), []byte("existing"), 0600); err != nil {
		t.Fatal(err)
	}
	if !bundledOrInstalled(dir, f) {
		t.Fatal("installed file skipped")
	}
	for name, source := range map[string]string{"geoip_IR.dat": "chocolate4u", "geoip_FDeghy.dat": "FDeghy", "geosite_FDeghy.dat": "FDeghy", "iran.dat": "bootmortis"} {
		entry := geofileAllowlist[name]
		if entry.FileName != name || !strings.Contains(entry.URL, "/"+source+"/") {
			t.Fatal(name, entry)
		}
	}
	cfg := []byte(`["ext:geosite_FDeghy.dat:ir","ext:iran.dat:ir","ext:geoip_IR.dat:ir"]`)
	if got := strings.Join(missingGeofiles(cfg, dir), ","); got != "geosite_FDeghy.dat,iran.dat" {
		t.Fatal(got)
	}
}
