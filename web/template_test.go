package web

import (
	"html/template"
	"io/fs"
	"testing"
)

// getHtmlTemplate drops a folder whose templates do not parse, so a broken page would
// only show up at run time.
func TestTemplatesParse(t *testing.T) {
	templates := template.New("").Funcs(template.FuncMap{"i18n": func(string, ...string) string { return "" }})
	err := fs.WalkDir(htmlFS, "html", func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		_, err = templates.ParseFS(htmlFS, path)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
}
