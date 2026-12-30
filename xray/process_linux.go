package xray

import (
	"os/exec"
	"syscall"
)

// endWithPanel stops the core when the panel is killed: left alone, it would keep every port
// from the core the next panel starts.
func endWithPanel(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Pdeathsig: syscall.SIGKILL}
}
