package service

import (
	"path/filepath"
	"testing"

	"github.com/mhsanaei/3x-ui/v2/database"
)

func TestRandomizeSubPaths(t *testing.T) {
	if err := database.InitDB(filepath.Join(t.TempDir(), "x-ui.db")); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = database.CloseDB() })
	s := &SettingService{}
	if err := s.RandomizeSubPaths(); err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{"/sub/": true, "/json/": true, "/clash/": true, "": true}
	for _, get := range []func() (string, error){s.GetSubPath, s.GetSubJsonPath, s.GetSubClashPath} {
		path, err := get()
		if err != nil || seen[path] || len(path) != 20 || path[0] != '/' || path[19] != '/' {
			t.Fatalf("path %q, err %v", path, err)
		}
		seen[path] = true
	}
}
