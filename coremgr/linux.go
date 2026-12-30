//go:build linux

package coremgr

import (
	"os"
	"os/exec"
	"runtime"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"github.com/mhsanaei/3x-ui/v2/logger"
	"golang.org/x/sys/unix"
)

func isolate(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true, Pdeathsig: syscall.SIGKILL}
}
func terminate(cmd *exec.Cmd, done chan struct{}) {
	group := -cmd.Process.Pid
	syscall.Kill(group, syscall.SIGTERM)
	select {
	case <-done:
		return
	case <-time.After(3 * time.Second):
	}
	syscall.Kill(group, syscall.SIGKILL)
	select {
	case <-done:
	case <-time.After(time.Second):
	}
}

// Clean up any helper left behind as soon as the leader exits, before the next tick.
func reapGroup(cmd *exec.Cmd) { syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL) }

func isolateMita(cmd *exec.Cmd, dir string) {
	cmd.SysProcAttr.Chroot = dir
	cmd.Dir = "/"
	cmd.Path = "/core"
}

var warnUnconfined sync.Once

// startConfined starts cmd from a thread that may open TCP connections to port
// only; the child inherits the limit. Without kernel support mieruConfined decides.
func startConfined(cmd *exec.Cmd, port int, done chan struct{}) error {
	started := make(chan error, 1)
	go func() {
		runtime.LockOSThread()
		// The limited thread has to end afterwards, and its end kills every child it
		// started (parent-death signal). Leave a thread with other cores alone.
		children, e := os.ReadFile("/proc/thread-self/children")
		if len(children) > 0 {
			started <- startConfined(cmd, port, done) // on another thread, this one is locked
			runtime.UnlockOSThread()
			return
		}
		if e != nil || landlockABI() < 4 || !limitConnect(port) {
			if e = mieruConfined(0); e == nil {
				warnUnconfined.Do(func() {
					logger.Warning("XUI_MIERU_UNCONFINED is set: Mieru users can reach local services of this server")
				})
				e = cmd.Start()
			}
			started <- e
			runtime.UnlockOSThread()
			return
		}
		e = cmd.Start()
		started <- e
		if e == nil {
			<-done
		}
		// still locked: the thread ends with this goroutine
	}()
	return <-started
}

// landlockABI is below 4 where the kernel cannot limit TCP connections.
func landlockABI() int {
	abi, _, _ := unix.Syscall(unix.SYS_LANDLOCK_CREATE_RULESET, 0, 0, unix.LANDLOCK_CREATE_RULESET_VERSION)
	return int(abi)
}

func limitConnect(port int) bool {
	const connectTCP, netPort = unix.LANDLOCK_ACCESS_NET_CONNECT_TCP, 2 // LANDLOCK_RULE_NET_PORT
	attr := [2]uint64{0, connectTCP}
	fd, _, e := unix.Syscall(unix.SYS_LANDLOCK_CREATE_RULESET, uintptr(unsafe.Pointer(&attr)), unsafe.Sizeof(attr), 0)
	if e != 0 {
		return false
	}
	defer unix.Close(int(fd))
	rule := [2]uint64{connectTCP, uint64(port)}
	if _, _, e = unix.Syscall6(unix.SYS_LANDLOCK_ADD_RULE, fd, netPort, uintptr(unsafe.Pointer(&rule)), 0, 0, 0); e != 0 {
		return false
	}
	if unix.Prctl(unix.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != nil {
		return false
	}
	_, _, e = unix.Syscall(unix.SYS_LANDLOCK_RESTRICT_SELF, fd, 0, 0)
	return e == 0
}
