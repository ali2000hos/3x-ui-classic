package service

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/mhsanaei/3x-ui/v2/config"
	"github.com/mhsanaei/3x-ui/v2/util/json_util"
	"github.com/mhsanaei/3x-ui/v2/xray"
	"github.com/yuin/gopher-lua/parse"
)

// The panel can select an existing admin-installed file, never upload or execute Lua.
// Preserve the saved rule set when switching to script mode; Xray only accepts one.
func localLua(raw json_util.RawMessage, routing bool) (json_util.RawMessage, bool, error) {
	var object map[string]json.RawMessage
	if len(raw) == 0 {
		return raw, false, nil
	}
	if err := json.Unmarshal(raw, &object); err != nil {
		return raw, false, err
	}
	name := ""
	found := false
	for k, v := range object {
		if !strings.EqualFold(k, "script") {
			continue
		}
		if found || json.Unmarshal(v, &name) != nil {
			return nil, false, fmt.Errorf("expected a single Lua script filename")
		}
		found = true
		delete(object, k)
	}
	if name == "" {
		return raw, false, nil
	}
	dir, err := filepath.Abs(config.GetBinFolderPath())
	if err != nil {
		return nil, false, err
	}
	if name != filepath.Base(name) || strings.ContainsAny(name, "\\:/") || filepath.Ext(name) != ".lua" {
		return nil, false, fmt.Errorf("select a .lua filename inside the Xray bin folder")
	}
	path := filepath.Join(dir, name)
	st, err := os.Lstat(path)
	if err != nil || !st.Mode().IsRegular() || st.Size() > 1<<20 {
		return nil, false, fmt.Errorf("Lua script must be a regular file up to 1 MiB in bin")
	}
	file, err := os.Open(path)
	if err != nil {
		return nil, false, err
	}
	defer file.Close()
	if _, err = parse.Parse(file, name); err != nil {
		return nil, false, fmt.Errorf("invalid Lua syntax: %w", err)
	}
	object["script"], _ = json.Marshal(path)
	if routing {
		for k := range object {
			if strings.EqualFold(k, "rules") || strings.EqualFold(k, "domainStrategy") {
				delete(object, k)
			}
		}
	}
	result, err := json.Marshal(object)
	return result, true, err
}

func applyPanelLua(cfg *xray.Config) error {
	var err error
	if cfg.DNSConfig, _, err = localLua(cfg.DNSConfig, false); err != nil {
		return fmt.Errorf("DNS: %w", err)
	}
	if cfg.RouterConfig, _, err = localLua(cfg.RouterConfig, true); err != nil {
		return fmt.Errorf("routing: %w", err)
	}
	return nil
}
