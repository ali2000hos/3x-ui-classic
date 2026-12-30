package coremgr

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

func TestWorkspacesOfAKilledPanel(t *testing.T) {
	open := func(root string) *Manager {
		m, e := New(root)
		if e != nil {
			t.Fatal(e)
		}
		t.Cleanup(m.Close)
		return m
	}
	fill := func(m *Manager) string {
		dir, e := m.workspace("aether-")
		if e != nil {
			t.Skip(e)
		}
		if e = os.WriteFile(filepath.Join(dir, "key"), nil, 0600); e != nil {
			t.Fatal(e)
		}
		t.Cleanup(func() { os.RemoveAll(filepath.Dir(dir)) })
		return dir
	}
	root := t.TempDir()
	kill := func(m *Manager) { m.workspaces.Close(); m.workspaces = nil } // the kernel frees the lock
	another := open(t.TempDir())
	running, foreign := fill(open(root)), fill(another)
	kill(another)
	killed := open(root)
	left := fill(killed)
	kill(killed)

	helper := exec.Command("sleep", "60")
	helper.Dir = left
	if e := helper.Start(); e != nil {
		t.Skip("no sleep:", e)
	}
	open(root)
	if _, e := os.Stat(left); e != nil {
		t.Error("removed the files of a running helper")
	}
	helper.Process.Kill()
	helper.Wait()
	m := open(root)
	if _, e := os.Stat(filepath.Dir(left)); !os.IsNotExist(e) {
		t.Error("left files of a killed panel", e)
	}
	for _, dir := range []string{running, foreign} {
		if _, e := os.Stat(dir); e != nil {
			t.Error("removed files of another panel", e)
		}
	}
	dir := fill(m)
	os.RemoveAll(dir)
	m.Close()
	if _, e := os.Stat(filepath.Dir(dir)); !os.IsNotExist(e) {
		t.Error("left an empty directory", e)
	}
}
