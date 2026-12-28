package localops

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestBackupRetentionAfterClockChange(t *testing.T) {
	root := t.TempDir()
	p := BackupPlan{Keep: 1}
	now := time.Now()
	first, e := createBackup(root, p, []byte("old"), now)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = createBackup(root, p, []byte("new"), now); e == nil {
		t.Fatal("overwriting existing backup")
	}
	second, e := createBackup(root, p, []byte("new"), now.Add(-time.Hour))
	if e != nil {
		t.Fatal(e)
	}
	files, e := listBackups(filepath.Join(root, "local", "backups"))
	if e != nil || len(files) != 1 || files[0].Name != second || first == second {
		t.Fatal(files, e)
	}
}
func TestBackupDirectorySymlink(t *testing.T) {
	root := t.TempDir()
	dest := t.TempDir()
	if e := os.Symlink(dest, filepath.Join(root, "local")); e != nil {
		t.Fatal(e)
	}
	if _, e := createBackup(root, BackupPlan{Keep: 1}, []byte("db"), time.Now()); e == nil {
		t.Fatal("redirected backup accepted")
	}
	if files, e := os.ReadDir(dest); e != nil || len(files) > 0 {
		t.Fatal("wrote outside backup folder")
	}
}
