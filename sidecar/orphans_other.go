//go:build !linux

package sidecar

import "os/exec"

func dieWithParent(*exec.Cmd) {}

// KillOrphans is only needed on Linux, where the panel runs as a service.
func KillOrphans(string) {}
