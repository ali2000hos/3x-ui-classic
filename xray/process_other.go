//go:build !linux

package xray

import "os/exec"

func endWithPanel(*exec.Cmd) {}
