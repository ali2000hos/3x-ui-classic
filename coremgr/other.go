//go:build !linux

package coremgr

import (
	"errors"
	"os/exec"
)

func isolate(*exec.Cmd)                  {}
func terminate(*exec.Cmd, chan struct{}) {}

func reapGroup(*exec.Cmd) {}

func isolateMita(*exec.Cmd, string) {}

func startConfined(cmd *exec.Cmd, _ int, _ chan struct{}) error { return cmd.Start() }

func landlockABI() int { return 0 }

func (m *Manager) workspace(string) (string, error) {
	return "", errors.New("VPN runtime requires Linux")
}

func (m *Manager) sweepWorkspaces() {}
