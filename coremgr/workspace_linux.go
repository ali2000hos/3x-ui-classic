package coremgr

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"
)

// workspacePrefix is different for every installation on the host.
func (m *Manager) workspacePrefix() string {
	sum := sha256.Sum256([]byte(m.root))
	return fmt.Sprintf("/dev/shm/xui-%x-", sum[:8])
}

// workspace makes a private directory in RAM for one helper. Those of one manager are
// together in a directory that it keeps locked: a killed panel loses the lock.
func (m *Manager) workspace(pattern string) (string, error) {
	var fs unix.Statfs_t
	if unix.Statfs("/dev/shm", &fs) != nil || fs.Type != unix.TMPFS_MAGIC {
		return "", errors.New("VPN runtime requires tmpfs at /dev/shm")
	}
	m.workspaceMu.Lock()
	defer m.workspaceMu.Unlock()
	if m.workspaces != nil {
		if _, e := os.Lstat(m.workspaces.Name()); e != nil { // removed by hand
			m.workspaces.Close()
			m.workspaces = nil
		}
	}
	if m.workspaces == nil {
		dir, e := os.MkdirTemp("/dev/shm", filepath.Base(m.workspacePrefix()))
		if e != nil {
			return "", e
		}
		f, e := os.Open(dir)
		if e == nil {
			e = unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB)
		}
		if e != nil {
			f.Close()
			os.Remove(dir)
			return "", e
		}
		m.workspaces = f
	}
	return os.MkdirTemp(m.workspaces.Name(), pattern)
}

// sweepWorkspaces removes what a killed panel of this installation left in RAM.
func (m *Manager) sweepWorkspaces() {
	dirs, _ := filepath.Glob(m.workspacePrefix() + "*")
	for _, dir := range dirs {
		f, e := os.OpenFile(dir, unix.O_DIRECTORY|unix.O_NOFOLLOW, 0)
		if e != nil {
			continue
		}
		st, e := f.Stat()
		if e == nil && st.Mode().Perm() == 0700 && int(st.Sys().(*syscall.Stat_t).Uid) == os.Geteuid() &&
			unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB) == nil && !inUse(dir) {
			_ = os.RemoveAll(dir)
		}
		f.Close()
	}
}

// inUse reports whether a helper outlived its panel.
func inUse(dir string) bool {
	procs, _ := filepath.Glob("/proc/[0-9]*")
	for _, p := range procs {
		cwd, _ := os.Readlink(p + "/cwd")
		args, _ := os.ReadFile(p + "/cmdline")
		if strings.HasPrefix(cwd, dir) || bytes.Contains(args, []byte(dir)) {
			return true
		}
	}
	return false
}
