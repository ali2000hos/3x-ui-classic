package xray

import (
	"bufio"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"github.com/mhsanaei/3x-ui/v2/logger"
	"github.com/op/go-logging"
)

// A panel that is killed must not leave a core behind that holds the ports of the next one.
func TestCoreEndsWithKilledPanel(t *testing.T) {
	if os.Getenv("CORE_TEST_PANEL") != "" { // the panel
		logger.InitLogger(logging.CRITICAL)
		p := NewProcess(&Config{})
		if err := p.Start(); err != nil {
			t.Fatal(err)
		}
		fmt.Println(p.cmd.Process.Pid)
		time.Sleep(time.Minute)
		return
	}
	dir := t.TempDir()
	core := "#!/bin/sh\n[ \"$1\" = -version ] && exit\nexec sleep 60\n"
	if err := os.WriteFile(filepath.Join(dir, GetBinaryName()), []byte(core), 0o700); err != nil {
		t.Fatal(err)
	}
	panel := exec.Command(os.Args[0], "-test.run=^TestCoreEndsWithKilledPanel$")
	panel.Env = append(os.Environ(), "CORE_TEST_PANEL=1", "XUI_BIN_FOLDER="+dir, "XUI_LOG_FOLDER="+dir)
	out, err := panel.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := panel.Start(); err != nil {
		t.Fatal(err)
	}
	line, _ := bufio.NewReader(out).ReadString('\n')
	var pid int
	_, err = fmt.Sscan(line, &pid)
	panel.Process.Kill()
	panel.Wait()
	if err != nil {
		t.Fatal(line, err)
	}
	for range 100 {
		stat, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
		var state string
		fmt.Sscanf(string(stat), "%d %s %s", new(int), new(string), &state)
		if err != nil || state == "Z" { // a container without an init keeps the zombie
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	syscall.Kill(pid, syscall.SIGKILL)
	t.Fatal("the core outlived the panel")
}
