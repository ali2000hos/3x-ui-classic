package web

import (
	"io/fs"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/pelletier/go-toml/v2"
)

// A translation file that does not parse stops the panel from starting.
func TestTranslationsParse(t *testing.T) {
	files, err := fs.Glob(i18nFS, "translation/*.toml")
	if err != nil || len(files) == 0 {
		t.Fatal("no translation files", err)
	}
	for _, f := range files {
		data, err := i18nFS.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		if err := toml.Unmarshal(data, &map[string]any{}); err != nil {
			t.Error(f, err)
		}
	}
}

// The Slovak file has every key and placeholder of the English one.
func TestTranslationsComplete(t *testing.T) {
	placeholder := regexp.MustCompile(`\{\{[^}]*\}\}`)
	read := func(f string) map[string]string {
		data, err := i18nFS.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		var tree map[string]any
		if err := toml.Unmarshal(data, &tree); err != nil {
			t.Fatal(f, err)
		}
		flat := map[string]string{}
		var walk func(prefix string, node map[string]any)
		walk = func(prefix string, node map[string]any) {
			for k, v := range node {
				if sub, ok := v.(map[string]any); ok {
					walk(prefix+k+".", sub)
				} else if s, ok := v.(string); ok {
					found := placeholder.FindAllString(s, -1)
					slices.Sort(found)
					flat[prefix+k] = strings.Join(found, "")
				}
			}
		}
		walk("", tree)
		return flat
	}
	english := read("translation/translate.en_US.toml")
	slovak := read("translation/translate.sk_SK.toml")
	for key, placeholders := range english {
		got, ok := slovak[key]
		if !ok || got != placeholders {
			t.Error("sk_SK:", key)
		}
	}
}
