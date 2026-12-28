package sidecar

import (
	"os"
	"strconv"
	"strings"
	"syscall"

	"github.com/mhsanaei/3x-ui/v2/logger"
)

// KillOrphans ends copies of binary that an earlier panel left running: they would
// keep their ports with an old configuration.
func KillOrphans(binary string) {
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
		if argv0, _, _ := strings.Cut(string(cmdline), "\x00"); argv0 == binary {
			if syscall.Kill(pid, syscall.SIGKILL) == nil {
				logger.Warning("ended an orphaned sidecar process:", binary, pid)
			}
		}
	}
}
