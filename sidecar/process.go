package sidecar

import (
	"os"
	"os/exec"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/mhsanaei/3x-ui/v2/logger"
)

const stopTimeout = 5 * time.Second

// Process is a running sidecar. Its output goes to the panel log.
type Process struct {
	cmd  *exec.Cmd
	done chan struct{}
}

// Start runs the program.
func Start(label, binary string, args ...string) (*Process, error) {
	cmd := exec.Command(binary, args...)
	dieWithParent(cmd)
	cmd.Env = append(os.Environ(), "RUST_LOG=warn") // Telemt logs new clients' links, with their secrets, as info
	out := &lineLogger{label: label}
	cmd.Stdout, cmd.Stderr = out, out
	// a child of the program keeps the output pipe open: do not let it keep Wait from returning
	cmd.WaitDelay = time.Second
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	p := &Process{cmd: cmd, done: make(chan struct{})}
	go func() {
		if err := cmd.Wait(); err != nil {
			logger.Infof("%s exited: %v", label, err)
		}
		close(p.done)
	}()
	return p, nil
}

// Binary is the program the process runs.
func (p *Process) Binary() string { return p.cmd.Path }

// Running reports whether the program has not exited.
func (p *Process) Running() bool {
	select {
	case <-p.done:
		return false
	default:
		return true
	}
}

// Stop asks the program to end and kills it if it does not.
func (p *Process) Stop() {
	if !p.Running() {
		return
	}
	// Windows has no SIGTERM: the signal fails and the kill below follows at once
	if p.cmd.Process.Signal(syscall.SIGTERM) == nil {
		select {
		case <-p.done:
			return
		case <-time.After(stopTimeout):
		}
	}
	_ = p.cmd.Process.Kill()
	select {
	case <-p.done:
	case <-time.After(stopTimeout):
		logger.Warning("sidecar process", p.cmd.Process.Pid, "did not exit")
	}
}

// lineLogger forwards whole lines of a child's output to the panel log.
type lineLogger struct {
	mu    sync.Mutex
	label string
	rest  string
}

func (w *lineLogger) Write(b []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	lines := strings.Split(w.rest+string(b), "\n")
	w.rest = lines[len(lines)-1]
	if len(w.rest) > 4096 { // a program that never ends its line
		w.rest = ""
	}
	for _, line := range lines[:len(lines)-1] {
		if line = strings.TrimSpace(line); line != "" {
			logger.Info(w.label, "|", line)
		}
	}
	return len(b), nil
}
