package coremgr

import (
	"bytes"
	"context"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strconv"
	"syscall"
	"time"
)

func trustedVPNBinary(path string) bool {
	path, err := filepath.EvalSymlinks(path)
	if err != nil {
		return false
	}
	for dir := filepath.Dir(path); dir != "/"; dir = filepath.Dir(dir) {
		st, e := os.Stat(dir)
		if e != nil || !st.IsDir() || st.Mode()&0022 != 0 || st.Sys().(*syscall.Stat_t).Uid != 0 {
			return false
		}
	}
	st, e := os.Stat(path)
	return e == nil && st.Mode().IsRegular() && st.Mode()&0111 != 0 && st.Mode()&0022 == 0 && st.Sys().(*syscall.Stat_t).Uid == 0
}
func trustedVPNDir(path string) bool {
	actual, e := filepath.EvalSymlinks(path)
	if e != nil || actual != path {
		return false
	}
	st, e := os.Stat(path)
	return e == nil && st.IsDir() && st.Mode()&0077 == 0 && int(st.Sys().(*syscall.Stat_t).Uid) == os.Geteuid()
}

// strongSwan 6.2 accepts a v1 configuration even when built without IKEv1.
// This warning is compiled into the v1-enabled VICI loader only. Match it
// before starting xl2tpd, discarding the private log after inspection.
type ikev1Check struct {
	found chan struct{}
	tail  []byte
}

func (c *ikev1Check) Write(p []byte) (int, error) {
	const marker = "WARNING: IKEv1 support is deprecated"
	b := append(c.tail, p...)
	if bytes.Contains(b, []byte(marker)) {
		select {
		case c.found <- struct{}{}:
		default:
		}
	}
	c.tail = append(c.tail[:0], b[max(0, len(b)-len(marker)):]...)
	return len(p), nil
}

// RunHostVPN is entered only by the panel's own foreground child. Both daemons
// inherit the same isolated process group. Closing either stops the supervisor.
func RunHostVPN() error {
	dir, err := os.Getwd()
	if err != nil || os.Geteuid() != 0 || !trustedVPNDir(dir) || !vpnPrivateDir.MatchString(dir) || len(dir) > 78 {
		return errHostSupervisor
	}
	parent, e := os.Stat("/proc/" + strconv.Itoa(os.Getppid()) + "/exe")
	self, se := os.Stat("/proc/self/exe")
	if e != nil || se != nil || !os.SameFile(parent, self) {
		return errHostSupervisor
	}
	_, err = os.Stat("xl2tpd.conf")
	l2tp := err == nil
	if err != nil && !os.IsNotExist(err) {
		return errHostSupervisor
	}
	if !trustedVPNBinary(hostSwan) || vpnCharon() == "" || l2tp && (!trustedVPNBinary(hostXL) || !trustedVPNBinary(hostPPP) || !vpnPolicyProtected()) {
		return errHostSupervisor
	}
	syscall.Umask(0077)
	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGTERM, os.Interrupt)
	defer cancel()
	exited := make(chan struct{}, 2)
	var processes []*os.Process
	probe := &ikev1Check{found: make(chan struct{}, 1)}
	start := func(exe string, args ...string) error {
		cmd := exec.Command(exe, args...)
		cmd.Env = vpnEnvironment(dir)
		if l2tp && exe != hostXL {
			cmd.Stdout = probe
		}
		cmd.SysProcAttr = &syscall.SysProcAttr{Pdeathsig: syscall.SIGKILL}
		if err := cmd.Start(); err != nil {
			return errHostSupervisor
		}
		processes = append(processes, cmd.Process)
		go func() { cmd.Wait(); exited <- struct{}{} }()
		return nil
	}
	defer func() {
		os.Remove("ready")
		for _, p := range processes {
			_ = p.Signal(syscall.SIGTERM)
		}
		timer := time.NewTimer(1600 * time.Millisecond)
		defer timer.Stop()
		for range processes {
			select {
			case <-exited:
			case <-timer.C:
				for _, p := range processes {
					_ = p.Kill()
				}
				return
			}
		}
	}()
	if e := start(vpnCharon()); e != nil {
		return e
	}
	wait, stop := context.WithTimeout(ctx, 6*time.Second)
	defer stop()
	for {
		if st, e := os.Lstat("charon.vici"); e == nil && st.Mode()&os.ModeSocket != 0 {
			break
		}
		select {
		case <-wait.Done():
			return errHostSupervisor
		case <-exited:
			exited <- struct{}{}
			return errHostSupervisor
		case <-time.After(100 * time.Millisecond):
		}
	}
	if _, e := swanCall(wait, dir, "--load-all", "--file", dir+"/swanctl.conf"); e != nil {
		return errHostSupervisor
	}
	if l2tp {
		select {
		case <-probe.found:
		case <-wait.Done():
			return errHostSupervisor
		case <-time.After(time.Second):
			return errHostSupervisor
		}
		if !vpnPolicyProtected() {
			return errHostSupervisor
		}
		if e := start(hostXL, "-D", "-c", dir+"/xl2tpd.conf", "-p", dir+"/l2tp.pid", "-C", dir+"/l2tp-control"); e != nil {
			return e
		}
	}
	if e := vpnWrite(dir, "ready", []byte("loaded\n")); e != nil {
		return errHostSupervisor
	}
	ticker := time.NewTicker(3 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-exited:
			exited <- struct{}{}
			return errHostSupervisor
		case <-ticker.C:
			if l2tp && !vpnPolicyProtected() {
				return errHostSupervisor
			}
		}
	}
}
