package sidecar

import (
	"os"
	"os/exec"
	"strconv"
	"strings"
	"syscall"

	"github.com/mhsanaei/3x-ui/v2/logger"
)

// dieWithParent ends the program with the panel, also when the panel is killed.
func dieWithParent(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Pdeathsig: syscall.SIGKILL}
}

// KillOrphans ends the programs under dir that an earlier panel left running: they
// would keep their ports with an old configuration.
func KillOrphans(dir string) {
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return
	}
	for _, entry := range entries {
		pid, err := strconv.Atoi(entry.Name())
		if err != nil || pid == os.Getpid() {
			continue
		}
		cmdline, err := os.ReadFile("/proc/" + entry.Name() + "/cmdline")
		if err != nil {
			continue
		}
		if argv0, _, _ := strings.Cut(string(cmdline), "\x00"); strings.HasPrefix(argv0, dir+"/") {
			if syscall.Kill(pid, syscall.SIGKILL) == nil {
				logger.Warning("ended an orphaned sidecar process:", argv0, pid)
			}
		}
	}
}
