package web

import (
	"html/template"
	"io"
	"io/fs"
	"regexp"
	"testing"
)

// getHtmlTemplate drops a folder whose templates do not parse, and a misspelled template
// name or a bad escaping context only shows up when the page is rendered.
func TestPagesRender(t *testing.T) {
	templates, err := (&Server{}).getHtmlTemplate(template.FuncMap{"i18n": func(string, ...string) string { return "" }})
	if err != nil {
		t.Fatal(err)
	}
	data := map[string]any{"base_path": "/", "cur_ver": "0", "title": "t", "host": "h", "request_uri": "/",
		"routes": []map[string]string{{"method": "GET", "path": "/", "description": "d"}}}
	for _, page := range []string{"login.html", "index.html", "inbounds.html", "settings.html", "xray.html", "api_docs.html"} {
		if err := templates.ExecuteTemplate(io.Discard, page, data); err != nil {
			t.Error(page, err)
		}
	}
}

// Assets are cached for a year, so their URL has to change with their content, not with the release number.
func TestAssetURLsFollowContent(t *testing.T) {
	stale := regexp.MustCompile(`assets/[^"\s]*\?[^"\s]*(\{\{ \.cur_ver|[a-z0-9]+")`)
	_ = fs.WalkDir(htmlFS, "html", func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		page, _ := htmlFS.ReadFile(path)
		if hit := stale.Find(page); hit != nil {
			t.Errorf("%s: %s", path, hit)
		}
		return nil
	})
	if len(AssetVersion()) != 12 {
		t.Fatal("asset version", AssetVersion())
	}
}
