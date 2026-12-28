package xray

import (
	"errors"
	"os"
)

// CheckCertFile bounds reads of TUIC certificate and key files.
func CheckCertFile(path string) error {
	info, err := os.Stat(path)
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() || info.Size() <= 0 || info.Size() > 1<<20 {
		return errors.New("certificate must be a non-empty regular file of at most 1 MiB")
	}
	return nil
}
