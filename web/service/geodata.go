package service

import (
	"encoding/json"
	"os"
	"path/filepath"

	"github.com/mhsanaei/3x-ui/v2/logger"
	"github.com/mhsanaei/3x-ui/v2/util/json_util"
)

// dropMissingGeoAssets leaves out scheduled geo downloads whose file is not on disk:
// the core only updates files that exist, and does not start when one is missing.
func dropMissingGeoAssets(geodata json_util.RawMessage, folder string) json_util.RawMessage {
	var parsed map[string]any
	if json.Unmarshal(geodata, &parsed) != nil {
		return geodata
	}
	assets, ok := parsed["assets"].([]any)
	if !ok {
		return geodata
	}
	kept := []any{}
	for _, asset := range assets {
		entry, _ := asset.(map[string]any)
		file, _ := entry["file"].(string)
		if info, err := os.Stat(filepath.Join(folder, file)); file != "" && err == nil && info.Mode().IsRegular() {
			kept = append(kept, asset)
		} else {
			logger.Warningf("geodata: %q is not in %s, so it is not updated until it exists", file, folder)
		}
	}
	if len(kept) == len(assets) {
		return geodata
	}
	parsed["assets"] = kept
	out, err := json.MarshalIndent(parsed, "", "  ")
	if err != nil {
		return geodata
	}
	return out
}
