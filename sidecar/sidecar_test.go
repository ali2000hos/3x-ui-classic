package sidecar

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/mhsanaei/3x-ui/v2/logger"
	"github.com/op/go-logging"
)

func TestMain(m *testing.M) {
	logger.InitLogger(logging.CRITICAL)
	os.Exit(m.Run())
}

func TestFetch(t *testing.T) {
	var buf bytes.Buffer
	zipped := gzip.NewWriter(&buf)
	files := tar.NewWriter(zipped)
	body := []byte("#!/bin/sh\n")
	if err := files.WriteHeader(&tar.Header{Name: "prog-1/prog", Mode: 0o755, Size: int64(len(body)), Typeflag: tar.TypeReg}); err != nil {
		t.Fatal(err)
	}
	files.Write(body)
	files.Close()
	zipped.Close()
	sum := sha256.Sum256(buf.Bytes())

	requests := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		requests++
		w.Write(buf.Bytes())
	}))
	defer server.Close()
	dest := filepath.Join(t.TempDir(), "bin", "prog")

	bad := Release{URL: server.URL, SHA256: hex.EncodeToString(make([]byte, 32)), Member: "prog"}
	if err := Fetch(server.Client(), bad, dest); err == nil {
		t.Fatal("a wrong checksum was accepted")
	}
	if _, err := os.Stat(dest); !os.IsNotExist(err) {
		t.Fatal("something was written despite the wrong checksum")
	}

	good := Release{URL: server.URL, SHA256: hex.EncodeToString(sum[:]), Member: "prog"}
	for range 2 {
		if err := Fetch(server.Client(), good, dest); err != nil {
			t.Fatal(err)
		}
	}
	if got, _ := os.ReadFile(dest); !bytes.Equal(got, body) {
		t.Fatalf("wrong content %q", got)
	}
	if requests != 2 {
		t.Fatalf("an installed program was downloaded again (%d requests)", requests)
	}
}

func TestProcessStop(t *testing.T) {
	p, err := Start("test", "/bin/sh", "-c", "echo hello; sleep 30")
	if err != nil {
		t.Skip("no shell:", err)
	}
	if !p.Running() {
		t.Fatal("not running")
	}
	p.Stop()
	if p.Running() {
		t.Fatal("still running after Stop")
	}
}
