package service

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLocalLuaModes(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("XUI_BIN_FOLDER", dir)
	if err := os.WriteFile(filepath.Join(dir, "r.lua"), []byte(`function HandleRoute(ctx, tag) if tag=="api" then return "api","stats" end return "direct","default" end`), 0600); err != nil {
		t.Fatal(err)
	}
	os.Symlink("r.lua", filepath.Join(dir, "alias.lua"))
	os.WriteFile(filepath.Join(dir, "bad.lua"), []byte("function ("), 0600)
	for _, name := range []string{"../r.lua", "alias.lua", "bad.lua", "missing.lua", "config.json"} {
		if _, _, err := localLua([]byte(`{"script":"`+name+`"}`), true); err == nil {
			t.Fatal(name)
		}
	}
	raw := []byte(`{"Script":"r.lua","rules":[{"outboundTag":"api"}],"domainStrategy":"AsIs","balancers":[]}`)
	result, found, err := localLua(raw, true)
	if err != nil || !found || strings.Contains(string(result), "rules") || strings.Contains(string(result), "domainStrategy") || !strings.Contains(string(result), "balancers") || !strings.Contains(string(raw), "rules") {
		t.Fatal(string(result), err)
	}
}
