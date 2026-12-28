//go:build !linux

package coremgr

import "os/exec"

func isolate(*exec.Cmd)                  {}
func terminate(*exec.Cmd, chan struct{}) {}

func reapGroup(*exec.Cmd) {}
