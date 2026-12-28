//go:build !linux

package sidecar

// KillOrphans is only needed on Linux, where the panel runs as a service.
func KillOrphans(string) {}
