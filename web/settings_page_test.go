package web

import (
	"html/template"
	"io"
	"strings"
	"testing"

	"github.com/pelletier/go-toml/v2"
)

// The settings page renders, and every text it asks for exists in every language.
func TestSettingsPageRenders(t *testing.T) {
	files, err := i18nFS.ReadDir("translation")
	if err != nil {
		t.Fatal(err)
	}
	for _, file := range files {
		data, err := i18nFS.ReadFile("translation/" + file.Name())
		if err != nil {
			t.Fatal(err)
		}
		var messages map[string]any
		if err := toml.Unmarshal(data, &messages); err != nil {
			t.Fatal(file.Name(), err)
		}
		missing := func(key string) bool {
			var node any = messages
			for part := range strings.SplitSeq(key, ".") {
				table, ok := node.(map[string]any)
				if !ok {
					return true
				}
				node = table[part]
			}
			_, ok := node.(string)
			return !ok
		}
		page, err := (&Server{}).getHtmlTemplate(template.FuncMap{"i18n": func(key string, _ ...string) string {
			if strings.HasPrefix(key, "pages.settings.") && missing(key) {
				t.Error(file.Name(), "lacks", key)
			}
			return key
		}})
		if err != nil {
			t.Fatal(err)
		}
		data2 := map[string]any{"base_path": "/", "cur_ver": "1", "host": "h", "request_uri": "/", "title": "t"}
		if err := page.ExecuteTemplate(io.Discard, "settings.html", data2); err != nil {
			t.Fatal(err)
		}
	}
}
