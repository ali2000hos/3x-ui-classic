// Package sys provides system utilities for monitoring network connections and CPU usage.
package sys

import (
	"os"
	"path/filepath"
)

// HostProc honours gopsutil's procfs override without depending on its private symbols.
func HostProc(parts ...string) string {
	root := os.Getenv("HOST_PROC")
	if root == "" {
		root = "/proc"
	}
	return filepath.Join(append([]string{root}, parts...)...)
}
