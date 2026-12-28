// Package sidecar runs the programs the panel needs besides Xray: it downloads a
// pinned, checksum-verified official release when one is first needed, and starts
// and stops the processes.
package sidecar

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path"
	"path/filepath"
)

// maxArchive bounds a download; a release archive is a few megabytes.
const maxArchive = 64 << 20

// Release is one downloadable archive of a program.
type Release struct {
	URL    string // a .tar.gz of an official release
	SHA256 string // of the archive
	Member string // base name of the program inside it
}

// Fetch leaves the release's program at dest, downloading it only when it is not
// there yet. Nothing is written unless the archive has the pinned checksum.
func Fetch(client *http.Client, release Release, dest string) error {
	if info, err := os.Stat(dest); err == nil && info.Mode().IsRegular() {
		return nil
	}
	resp, err := client.Get(release.URL)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("download of %s: %s", release.URL, resp.Status)
	}
	archive, err := io.ReadAll(io.LimitReader(resp.Body, maxArchive+1))
	if err != nil {
		return err
	}
	if len(archive) > maxArchive {
		return errors.New("download is too large")
	}
	sum := sha256.Sum256(archive)
	if got := hex.EncodeToString(sum[:]); got != release.SHA256 {
		return fmt.Errorf("checksum of %s is %s, expected %s", release.URL, got, release.SHA256)
	}
	return extract(archive, release.Member, dest)
}

// extract writes the named file of a .tar.gz to dest, complete or not at all.
func extract(archive []byte, member, dest string) error {
	zipped, err := gzip.NewReader(bytes.NewReader(archive))
	if err != nil {
		return err
	}
	files := tar.NewReader(zipped)
	for {
		header, err := files.Next()
		if errors.Is(err, io.EOF) {
			return fmt.Errorf("%s is not in the archive", member)
		}
		if err != nil {
			return err
		}
		if header.Typeflag != tar.TypeReg || path.Base(header.Name) != member {
			continue
		}
		if err := os.MkdirAll(filepath.Dir(dest), 0o750); err != nil {
			return err
		}
		tmp, err := os.CreateTemp(filepath.Dir(dest), ".download-*")
		if err != nil {
			return err
		}
		defer os.Remove(tmp.Name()) // no-op once renamed
		if _, err := io.Copy(tmp, io.LimitReader(files, maxArchive)); err != nil {
			tmp.Close()
			return err
		}
		if err := tmp.Chmod(0o750); err != nil {
			tmp.Close()
			return err
		}
		if err := tmp.Close(); err != nil {
			return err
		}
		return os.Rename(tmp.Name(), dest)
	}
}
