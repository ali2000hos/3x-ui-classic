package logger

import (
	"os"
	"path/filepath"
	"testing"
)

func TestCappedFileRotates(t *testing.T) {
	path := filepath.Join(t.TempDir(), "x.log")
	file, err := openCapped(path, 10)
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	for _, line := range []string{"first...\n", "second..\n"} {
		if _, err := file.Write([]byte(line)); err != nil {
			t.Fatal(err)
		}
	}
	old, _ := os.ReadFile(path + ".1")
	now, _ := os.ReadFile(path)
	if string(old) != "first...\n" || string(now) != "second..\n" {
		t.Errorf("old %q now %q", old, now)
	}
}
