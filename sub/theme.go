package sub

import (
	"bytes"
	"errors"
	"fmt"
	"html/template"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"syscall"
)

const maxThemeSize = 1 << 20

// renderTheme renders the admin's own info page from dir: sub.html, else
// index.html. The directory comes from the settings only; nothing from a request
// picks a file, and a link that leads outside the directory is refused.
func renderTheme(dir string, funcs template.FuncMap, data any) ([]byte, error) {
	if !filepath.IsAbs(dir) {
		return nil, fmt.Errorf("theme directory %q is not an absolute path", dir)
	}
	// os.Root refuses links that lead outside, including ones swapped in while we read
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	for _, name := range []string{"sub.html", "index.html"} {
		text, err := readTheme(root, name)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, err
		}
		page, err := template.New(name).Funcs(funcs).Parse(string(text))
		if err != nil {
			return nil, err
		}
		// buffered, so that a failing template leaves nothing half written
		var out bytes.Buffer
		if err := page.Execute(&out, data); err != nil {
			return nil, err
		}
		return out.Bytes(), nil
	}
	return nil, fmt.Errorf("no sub.html or index.html in %s", dir)
}

// readTheme reads one regular file of at most maxThemeSize from root.
func readTheme(root *os.Root, name string) ([]byte, error) {
	// non-blocking, so that opening a FIFO does not hang
	file, err := root.OpenFile(name, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("%s is not a regular file", name)
	}
	text, err := io.ReadAll(io.LimitReader(file, maxThemeSize+1))
	if err == nil && len(text) > maxThemeSize {
		err = fmt.Errorf("%s is larger than %d bytes", name, maxThemeSize)
	}
	return text, err
}
