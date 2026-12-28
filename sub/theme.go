package sub

import (
	"bytes"
	"errors"
	"fmt"
	"html/template"
	"io/fs"
	"os"
	"path/filepath"
)

const maxThemeSize = 1 << 20

// renderTheme renders the admin's own info page from dir: sub.html, else
// index.html. The directory comes from the settings only; nothing from a request
// picks a file, and a link that leads outside the directory is refused.
func renderTheme(dir string, funcs template.FuncMap, data any) ([]byte, error) {
	if !filepath.IsAbs(dir) {
		return nil, fmt.Errorf("theme directory %q is not an absolute path", dir)
	}
	root, err := filepath.EvalSymlinks(dir)
	if err != nil {
		return nil, err
	}
	for _, name := range []string{"sub.html", "index.html"} {
		path, err := filepath.EvalSymlinks(filepath.Join(root, name))
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, err
		}
		if rel, err := filepath.Rel(root, path); err != nil || !filepath.IsLocal(rel) {
			return nil, fmt.Errorf("%s leads outside the theme directory", name)
		}
		// checked before opening: reading a FIFO or a device would hang
		info, err := os.Stat(path)
		if err != nil {
			return nil, err
		}
		if !info.Mode().IsRegular() || info.Size() > maxThemeSize {
			return nil, fmt.Errorf("%s is not a regular file of at most %d bytes", name, maxThemeSize)
		}
		text, err := os.ReadFile(path)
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
