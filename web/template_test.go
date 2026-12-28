package web

import (
	"html/template"
	"io"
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
