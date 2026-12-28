package service

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mhsanaei/3x-ui/v2/logger"
	"github.com/mhsanaei/3x-ui/v2/util/json_util"
	"github.com/mhsanaei/3x-ui/v2/xray"
	"github.com/op/go-logging"
)

func TestGeodataReachesTheCore(t *testing.T) {
	logger.InitLogger(logging.CRITICAL)
	var config xray.Config
	if out, _ := json.Marshal(&config); strings.Contains(string(out), "geodata") {
		t.Error("an unset section is written:", string(out))
	}
	template := `{"geodata":{"cron":"0 4 * * *","assets":[{"url":"https://example.com/a","file":"here.dat"},{"url":"https://example.com/b","file":"gone.dat"}]}}`
	if err := json.Unmarshal([]byte(template), &config); err != nil {
		t.Fatal(err)
	}
	if config.Equals(&xray.Config{}) {
		t.Error("a geodata change must restart the core")
	}
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "here.dat"), []byte("x"), 0o644)
	out := string(dropMissingGeoAssets(config.Geodata, dir))
	if !strings.Contains(out, "here.dat") || strings.Contains(out, "gone.dat") || !strings.Contains(out, "0 4 * * *") {
		t.Error(out)
	}
	for _, unchanged := range []string{``, `null`, `{"cron":"0 4 * * *"}`} {
		if got := dropMissingGeoAssets(json_util.RawMessage(unchanged), dir); string(got) != unchanged {
			t.Error(unchanged, string(got))
		}
	}
}
