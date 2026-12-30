//go:build !linux

package coremgr

func trustedVPNBinary(string) bool { return false }
func trustedVPNDir(string) bool    { return false }
func RunHostVPN() error            { return errHostSupervisor }
