package xraycompat_test

import (
	"os"
	"strings"
	"testing"

	"github.com/xtls/xray-core/infra/conf/serial"
	_ "github.com/xtls/xray-core/main/distro/all"
)

// The hand-written tunnel pair the reverse tab will have to generate.
func TestReverseSamplesLoadInCore(t *testing.T) {
	for _, name := range []string{"reverse-server-a.json", "reverse-server-b.json"} {
		raw, err := os.ReadFile("../../testenv/fixtures/" + name)
		if err != nil {
			t.Fatal(err)
		}
		// geoip.dat is not available to tests; the core binary checks the real name
		config := strings.ReplaceAll(string(raw), "geoip:private", "10.0.0.0/8")
		decoded, err := serial.DecodeJSONConfig(strings.NewReader(config))
		if err == nil {
			_, err = decoded.Build()
		}
		if err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
}
