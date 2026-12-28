package coremgr

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// One stale record must not disable the manager or be dropped by the next save.
func TestLoadKeepsInvalidInstance(t *testing.T) {
	root := t.TempDir()
	state := `[{"name":"stale","kind":"gone","version":"0","port":41000,"enabled":true},{"name":"other","kind":"gone","version":"0","port":41001}]`
	if err := os.WriteFile(filepath.Join(root, "instances.json"), []byte(state), 0600); err != nil {
		t.Fatal(err)
	}
	m, err := New(root)
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	m.Tick()
	if s := m.Snapshot(); len(s.Instances) != 2 || s.Instances[0].Running || s.Instances[1].Running {
		t.Fatalf("%+v", s.Instances)
	}
	if _, err = m.Action("delete", Instance{Name: "other"}); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(filepath.Join(root, "instances.json"))
	if !strings.Contains(string(b), "stale") {
		t.Fatal("invalid record lost on save")
	}
	if err = os.WriteFile(filepath.Join(root, "instances.json"), []byte(`[{"name":"../x"}]`), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err = New(root); err == nil {
		t.Fatal("path-like name accepted")
	}
}
