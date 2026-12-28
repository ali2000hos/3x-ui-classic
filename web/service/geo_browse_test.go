package service

import (
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/xtls/xray-core/common/geodata"
	"google.golang.org/protobuf/proto"
)

func TestBrowseGeo(t *testing.T) {
	dir := t.TempDir()
	write := func(name string, message proto.Message) {
		data, err := proto.Marshal(message)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, name), data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("geosite.dat", &geodata.GeoSiteList{Entry: []*geodata.GeoSite{{Code: "TEST", Domain: []*geodata.Domain{
		{Type: geodata.Domain_Domain, Value: "a.example"}, {Type: geodata.Domain_Full, Value: "b.example"}}}}})
	write("geoip_x.dat", &geodata.GeoIPList{Entry: []*geodata.GeoIP{{Code: "IR", Cidr: []*geodata.CIDR{
		{Ip: []byte{10, 0, 0, 0}, Prefix: 8}}}}})

	view, err := browseGeo(dir, "", "", "")
	if err != nil || !slices.Equal(view.Files, []string{"geoip_x.dat", "geosite.dat"}) {
		t.Fatal(view, err)
	}
	view, err = browseGeo(dir, "geosite.dat", "", "")
	if err != nil || len(view.Categories) != 1 || view.Categories[0] != (GeoCategory{"test", 2}) {
		t.Fatal(view, err)
	}
	view, err = browseGeo(dir, "geosite.dat", "test", "b.ex")
	if err != nil || view.Total != 1 || !slices.Equal(view.Entries, []string{"full:b.example"}) {
		t.Fatal(view, err)
	}
	view, err = browseGeo(dir, "geoip_x.dat", "ir", "")
	if err != nil || !slices.Equal(view.Entries, []string{"10.0.0.0/8"}) {
		t.Fatal(view, err)
	}
	for _, name := range []string{"../geosite.dat", "x.json", "/etc/passwd"} {
		if _, err := browseGeo(dir, name, "", ""); err == nil {
			t.Error("read", name)
		}
	}
}
