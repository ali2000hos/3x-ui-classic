package xray

import (
	"crypto/sha256"
	"fmt"
	"os"
	"runtime"
	"testing"
)

func TestBundledQuotaBuild(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("Linux bundle")
	}
	t.Setenv("XUI_BIN_FOLDER", t.TempDir())
	old := QuotaSHA256
	t.Cleanup(func() { QuotaSHA256 = old })
	data := []byte("verified fixture")
	QuotaSHA256 = fmt.Sprintf("%x", sha256.Sum256(data))
	if QuotaAvailable() {
		t.Fatal("missing binary offered")
	}
	if err := os.WriteFile(quotaPath(), data, 0700); err != nil {
		t.Fatal(err)
	}
	if got, err := ServerBinary(true); err != nil || got != quotaPath() {
		t.Fatalf("valid bundle: %q, %v", got, err)
	}
	if err := os.WriteFile(quotaPath(), []byte("modified fixture"), 0700); err != nil {
		t.Fatal(err)
	}
	if _, err := ServerBinary(true); err == nil {
		t.Fatal("accepted changed binary")
	}
	if got, err := ServerBinary(false); err != nil || got != GetBinaryPath() {
		t.Fatal("official path affected by optional file")
	}
	QuotaSHA256 = ""
	if QuotaAvailable() {
		t.Fatal("unsigned local build offered")
	}
}
