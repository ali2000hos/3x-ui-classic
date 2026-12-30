package xray

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"sync/atomic"

	"github.com/mhsanaei/3x-ui/v2/config"
)

// QuotaSHA256 is embedded by the package builder, never read from uploadable settings.
var QuotaSHA256 string
var QuotaSelected atomic.Bool

func quotaPath() string {
	return filepath.Join(config.GetBinFolderPath(), "xray-quota-"+runtime.GOARCH)
}

func QuotaAvailable() bool {
	if runtime.GOOS != "linux" || len(QuotaSHA256) != 64 {
		return false
	}
	info, err := os.Lstat(quotaPath())
	return err == nil && info.Mode().IsRegular() && info.Mode()&0111 != 0
}

// ServerBinary leaves the official updater and key generation on the official path.
func ServerBinary(quota bool) (string, error) {
	if !quota {
		return GetBinaryPath(), nil
	}
	if !QuotaAvailable() {
		return "", errors.New("Xray quota build unavailable")
	}
	path := quotaPath()
	file, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer file.Close()
	h := sha256.New()
	if _, err := io.Copy(h, file); err != nil {
		return "", err
	}
	if hex.EncodeToString(h.Sum(nil)) != QuotaSHA256 {
		return "", errors.New("Xray quota build checksum mismatch")
	}
	return path, nil
}
