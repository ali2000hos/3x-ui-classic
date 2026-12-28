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
	t.Setenv("XUI_IR_GEO_SOURCE", "fdeghy")
	if !strings.Contains(geoURL(geofileAllowlist[f]), "/FDeghy/") {
		t.Fatal("override ignored")
	}
	for _, name := range []string{"geoip.dat", "geosite_RU.dat"} {
		if geoURL(geofileAllowlist[name]) != geofileAllowlist[name].URL {
			t.Fatal("non-Iran source changed")
		}
	}
	t.Setenv("XUI_IR_GEO_SOURCE", "invalid")
	if geoURL(geofileAllowlist[f]) != geofileAllowlist[f].URL {
		t.Fatal("unexpected override")
	}
}
