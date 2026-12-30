package sidecar

import (
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"testing"
	"time"
)

func TestKillOrphans(t *testing.T) {
	dir := t.TempDir()
	run := func(path string) *exec.Cmd {
		cmd := exec.Command("sleep", "60")
		cmd.Args[0] = path
		if err := cmd.Start(); err != nil {
			t.Skip("no sleep:", err)
		}
		// a program that has just started has no command line for a moment
		for range 100 {
			if line, _ := os.ReadFile("/proc/" + strconv.Itoa(cmd.Process.Pid) + "/cmdline"); len(line) > 0 {
				break
			}
			time.Sleep(10 * time.Millisecond)
		}
		return cmd
	}
	other := run(dir + "-other/1/core")
	defer func() { other.Process.Kill(); other.Wait() }()
	var orphans []*exec.Cmd
	for _, version := range []string{"1", "2"} {
		orphans = append(orphans, run(filepath.Join(dir, version, "core")))
	}
	KillOrphans(dir)
	for _, cmd := range orphans {
		cmd.Wait()
		if cmd.ProcessState.Success() {
			t.Fatal("not killed")
		}
	}
	// a killed process that nobody waited for has no command line any more
	if line, _ := os.ReadFile("/proc/" + strconv.Itoa(other.Process.Pid) + "/cmdline"); len(line) == 0 {
		t.Fatal("killed a foreign process")
	}
}

// The test runs itself as the panel that is killed.
func TestProcessEndsWithPanel(t *testing.T) {
	if file := os.Getenv("SIDECAR_CHILD_PID"); file != "" {
		if _, err := Start("test", "/bin/sh", "-c", "echo $$ > "+file+"; exec sleep 60"); err != nil {
			t.Fatal(err)
		}
		time.Sleep(time.Minute)
	}
	file := filepath.Join(t.TempDir(), "pid")
	panel := exec.Command(os.Args[0], "-test.run=^TestProcessEndsWithPanel$")
	panel.Env = append(os.Environ(), "SIDECAR_CHILD_PID="+file)
	if err := panel.Start(); err != nil {
		t.Fatal(err)
	}
	var pid []byte
	for range 100 {
		if pid, _ = os.ReadFile(file); len(pid) > 1 {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	panel.Process.Kill()
	panel.Wait()
	if len(pid) < 2 {
		t.Fatal("no child")
	}
	time.Sleep(200 * time.Millisecond)
	if line, _ := os.ReadFile("/proc/" + string(pid[:len(pid)-1]) + "/cmdline"); len(line) > 0 {
		t.Fatalf("still running: %q", line)
	}
}
