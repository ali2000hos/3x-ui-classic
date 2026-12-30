package localops

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"filippo.io/age"
	"github.com/mhsanaei/3x-ui/v2/coremgr"
)

type BackupPlan struct {
	Enabled, Encrypted, IncludeCores bool
	Recipient                        string
	HourUTC, Keep                    int
}
type File struct {
	Name      string
	Size      int64
	Encrypted bool
}

var backupName = regexp.MustCompile(`^classic-[0-9]{8}T[0-9]{6}Z-[0-9]{9}\.tar\.gz(\.age)?$`)

func (p BackupPlan) Validate() error {
	if p.HourUTC < 0 || p.HourUTC > 23 || p.Keep < 1 || p.Keep > 90 {
		return errors.New("UTC hour 0–23, retention 1–90")
	}
	if p.Encrypted {
		if _, e := age.ParseX25519Recipient(p.Recipient); e != nil {
			return errors.New("enter an age public recipient (age1…)")
		}
	}
	if !p.Encrypted && p.Recipient != "" {
		return errors.New("do not submit a key in plaintext mode")
	}
	return nil
}
func atomicFile(path string, fn func(*os.File) error) error {
	dir := filepath.Dir(path)
	if e := os.MkdirAll(dir, 0700); e != nil {
		return e
	}
	f, e := os.CreateTemp(dir, ".xui-")
	if e != nil {
		return e
	}
	defer os.Remove(f.Name())
	e = fn(f)
	if e == nil {
		e = f.Sync()
	}
	ce := f.Close()
	if e != nil {
		return e
	}
	if ce != nil {
		return ce
	}
	return os.Rename(f.Name(), path)
}
func saveJSON(path string, v any) error {
	return atomicFile(path, func(f *os.File) error { return json.NewEncoder(f).Encode(v) })
}
func loadJSON(path string, v any) error {
	b, e := os.ReadFile(path)
	if errors.Is(e, fs.ErrNotExist) {
		return nil
	}
	if e != nil {
		return e
	}
	return json.Unmarshal(b, v)
}

// Refuse a redirected archive directory before listing, pruning or opening files.
func checkBackupDir(dir string) error {
	for _, d := range []string{filepath.Dir(dir), dir} {
		info, e := os.Lstat(d)
		if errors.Is(e, fs.ErrNotExist) {
			continue
		}
		if e != nil {
			return e
		}
		if !info.IsDir() || info.Mode().Perm()&0022 != 0 {
			return errors.New("unsafe backup directory")
		}
	}
	return nil
}

func listBackups(dir string) ([]File, error) {
	if err := checkBackupDir(dir); err != nil {
		return nil, err
	}
	files := []File{}
	entries, e := os.ReadDir(dir)
	if errors.Is(e, fs.ErrNotExist) {
		return files, nil
	}
	if e != nil {
		return nil, e
	}
	for _, d := range entries {
		if !backupName.MatchString(d.Name()) || !d.Type().IsRegular() {
			continue
		}
		info, e := d.Info()
		if e != nil {
			return nil, e
		}
		files = append(files, File{d.Name(), info.Size(), strings.HasSuffix(d.Name(), ".age")})
	}
	slices.Reverse(files)
	return files, nil
}
func archive(dest io.Writer, root string, p BackupPlan, db []byte, now time.Time) error {
	var enc io.WriteCloser
	if p.Encrypted {
		key, e := age.ParseX25519Recipient(p.Recipient)
		if e != nil {
			return e
		}
		enc, e = age.Encrypt(dest, key)
		if e != nil {
			return e
		}
		dest = enc
	}
	z := gzip.NewWriter(dest)
	w := tar.NewWriter(z)
	add := func(name string, size int64, r io.Reader) error {
		if e := w.WriteHeader(&tar.Header{Name: name, Mode: 0600, Size: size, ModTime: now}); e != nil {
			return e
		}
		_, e := io.CopyN(w, r, size)
		return e
	}
	if e := add("x-ui.db", int64(len(db)), bytes.NewReader(db)); e != nil {
		return e
	}
	base, e := os.OpenRoot(root)
	if e != nil {
		return e
	}
	defer base.Close()
	include := []string{"local/sites.json", "local/backup.json"}
	if p.IncludeCores {
		include = append(include, "cores/instances.json", "cores/maintenance.json", "cores/connection.json", "cores/data")
	}
	var total int64
	for _, path := range include {
		if _, e = base.Lstat(path); errors.Is(e, fs.ErrNotExist) {
			continue
		} else if e != nil {
			return e
		}
		e = fs.WalkDir(base.FS(), path, func(name string, d fs.DirEntry, err error) error {
			live := strings.HasPrefix(name, "cores/data/")
			if live && errors.Is(err, fs.ErrNotExist) {
				return nil
			}
			if err != nil {
				return err
			}
			if d.IsDir() || !d.Type().IsRegular() {
				return nil
			}
			f, e := base.Open(name)
			if live && errors.Is(e, fs.ErrNotExist) {
				return nil
			}
			if e != nil {
				return e
			}
			defer f.Close()
			info, e := f.Stat()
			if e != nil {
				return e
			}
			if !info.Mode().IsRegular() {
				return errors.New("invalid data file")
			}
			total += info.Size()
			if total > 2<<30 {
				return errors.New("core data exceeds 2 GiB")
			}
			if name == "cores/instances.json" {
				if info.Size() > 64<<20 {
					return errors.New("instance settings exceed 64 MiB")
				}
				state, err := io.ReadAll(io.LimitReader(f, 64<<20))
				if err != nil {
					return err
				}
				key, err := coremgr.ProviderBackupKey(base, state)
				if err != nil {
					return err
				}
				if key != nil {
					if err = add("cores/provider.key", int64(len(key)), bytes.NewReader(key)); err != nil {
						return err
					}
				}
				return add(name, int64(len(state)), bytes.NewReader(state))
			}
			return add(name, info.Size(), f)
		})
		if e != nil {
			return e
		}
	}
	if e := w.Close(); e != nil {
		return e
	}
	if e := z.Close(); e != nil {
		return e
	}
	if enc != nil {
		return enc.Close()
	}
	return nil
}
func createBackup(root string, p BackupPlan, db []byte, now time.Time) (string, error) {
	if e := p.Validate(); e != nil {
		return "", e
	}
	dir := filepath.Join(root, "local", "backups")
	name := fmt.Sprintf("classic-%s-%09d.tar.gz", now.UTC().Format("20060102T150405Z"), now.Nanosecond())
	if p.Encrypted {
		name += ".age"
	}
	if e := checkBackupDir(dir); e != nil {
		return "", e
	}
	if _, err := os.Lstat(filepath.Join(dir, name)); !errors.Is(err, fs.ErrNotExist) {
		return "", errors.New("backup file already exists or is inaccessible")
	}
	if e := atomicFile(filepath.Join(dir, name), func(f *os.File) error { return archive(f, root, p, db, now) }); e != nil {
		return "", e
	}
	files, e := listBackups(dir)
	if e != nil {
		return name, e
	}
	// Even if the clock moved backwards, never prune the archive just created.
	kept := 1
	for _, old := range files {
		if old.Name == name {
			continue
		}
		if kept < p.Keep {
			kept++
			continue
		}
		if e = os.Remove(filepath.Join(dir, old.Name)); e != nil {
			return name, e
		}
	}
	return name, nil
}
func OpenBackup(root, name string, acceptRisk bool) (*os.File, error) {
	if !backupName.MatchString(name) || (!strings.HasSuffix(name, ".age") && !acceptRisk) {
		return nil, errors.New("invalid backup or missing plaintext acknowledgement")
	}
	dir := filepath.Join(root, "local", "backups")
	if err := checkBackupDir(dir); err != nil {
		return nil, err
	}
	r, e := os.OpenRoot(dir)
	if e != nil {
		return nil, e
	}
	defer r.Close()
	st, e := r.Lstat(name)
	if e != nil || !st.Mode().IsRegular() {
		return nil, errors.New("backup unavailable")
	}
	return r.Open(name)
}
